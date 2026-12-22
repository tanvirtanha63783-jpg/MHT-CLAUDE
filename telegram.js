'use strict';

const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');
const express = require('express');
const { z } = require('zod');
const {
  prisma,
  getProjectDir,
  resolveProjectFile,
  encryptSecret,
  decryptSecret,
  redactSecrets,
  sanitizeSubdomain,
  buildProjectUrl,
  logActivity,
  serializeBigInt,
  BOT_WORKER_MODE,
  MAX_BOT_RAM_MB,
  MAX_BOT_CPU_PERCENT,
} = require('./database');
const { requireAuth, validate, asyncHandler } = require('./middleware');

const router = express.Router();

// In-memory registry of isolated child processes for local worker mode
// Map<projectId, { child, startedAt, logs: string[], listeners: Set<Response>, ramMb, cpuPercent }>
const botProcesses = new Map();
const MAX_LOG_LINES = 250;

function appendLog(projectId, line) {
  const entry = getOrCreateLogEntry(projectId);
  const clean = redactSecrets(String(line || '').replace(/\r?\n$/, ''));
  if (!clean) return;
  const timestamped = `[${new Date().toISOString().slice(11, 19)}] ${clean}`;
  entry.logs.push(timestamped);
  if (entry.logs.length > MAX_LOG_LINES) {
    entry.logs.splice(0, entry.logs.length - MAX_LOG_LINES);
  }
  for (const res of entry.listeners) {
    try {
      res.write(`data: ${JSON.stringify({ line: timestamped })}\n\n`);
    } catch (_) {
      entry.listeners.delete(res);
    }
  }
}

function getOrCreateLogEntry(projectId) {
  let entry = botProcesses.get(projectId);
  if (!entry) {
    entry = {
      child: null,
      startedAt: null,
      logs: [],
      listeners: new Set(),
      ramMb: 0,
      cpuPercent: 0,
    };
    botProcesses.set(projectId, entry);
  }
  return entry;
}

function getLiveProcessInfo(projectId) {
  const entry = botProcesses.get(projectId);
  if (!entry || !entry.child || entry.child.killed || entry.child.exitCode !== null) {
    return { running: false, pid: null, uptimeSec: 0, ramMb: 0, cpuPercent: 0, logCount: entry ? entry.logs.length : 0 };
  }
  return {
    running: true,
    pid: entry.child.pid || null,
    uptimeSec: entry.startedAt ? Math.floor((Date.now() - entry.startedAt) / 1000) : 0,
    ramMb: entry.ramMb || 0,
    cpuPercent: entry.cpuPercent || 0,
    logCount: entry.logs.length,
  };
}

async function loadDecryptedEnv(projectId) {
  const vars = await prisma.envVar.findMany({ where: { projectId } });
  const envObj = {};
  for (const v of vars) {
    try {
      envObj[v.key] = decryptSecret(v.encryptedValue, v.iv, v.authTag);
    } catch (_) {
      // skip corrupted secret
    }
  }
  return envObj;
}

async function startBotProcess(project, userId) {
  if (BOT_WORKER_MODE === 'external') {
    await prisma.hostingInstance.upsert({
      where: { projectId: project.id },
      update: { state: 'QUEUED_EXTERNAL', lastError: null, updatedAt: new Date() },
      create: { projectId: project.id, state: 'QUEUED_EXTERNAL' },
    });
    await prisma.project.update({
      where: { id: project.id },
      data: { status: 'DEPLOYING', lastStartedAt: new Date() },
    });
    appendLog(project.id, '[MHT CLOUD] Bot queued for external dedicated Render Background Worker.');
    return { mode: 'external', queued: true };
  }

  const existing = getLiveProcessInfo(project.id);
  if (existing.running) {
    return { mode: 'local', alreadyRunning: true, pid: existing.pid };
  }

  const projectDir = getProjectDir(project.id);
  const safeEntry = String(project.entrypoint || 'index.js').replace(/[^a-zA-Z0-9._/-]/g, '');
  let entryPath;
  try {
    entryPath = resolveProjectFile(project.id, safeEntry).target;
  } catch (_) {
    throw Object.assign(new Error('Invalid bot entrypoint path.'), { statusCode: 400 });
  }

  if (!fs.existsSync(entryPath)) {
    throw Object.assign(
      new Error(`Entrypoint file "${safeEntry}" not found. Upload your bot files first.`),
      { statusCode: 400 }
    );
  }

  const projectEnv = await loadDecryptedEnv(project.id);
  const ramLimit = Math.min(Math.max(64, project.ramLimitMb || 256), MAX_BOT_RAM_MB);

  // Strict minimal environment: never leak host DATABASE_URL, SESSION_SECRET, or ENCRYPTION_KEY!
  const isolatedEnv = {
    NODE_ENV: 'production',
    PATH: process.env.PATH || '/usr/local/bin:/usr/bin:/bin',
    HOME: projectDir,
    ...projectEnv,
  };

  const entry = getOrCreateLogEntry(project.id);
  appendLog(project.id, `[MHT CLOUD] Starting isolated bot runtime (${project.runtime}, ${ramLimit}MB RAM limit)...`);
  appendLog(project.id, `[MHT CLOUD] Executing ${safeEntry}`);

  const child = spawn(
    process.execPath,
    [`--max-old-space-size=${ramLimit}`, entryPath],
    {
      cwd: projectDir,
      env: isolatedEnv,
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
    }
  );

  entry.child = child;
  entry.startedAt = Date.now();
  entry.ramMb = 18;
  entry.cpuPercent = 1.2;

  child.stdout.on('data', (chunk) => {
    const lines = String(chunk).split(/\r?\n/);
    for (const l of lines) if (l.trim()) appendLog(project.id, l);
  });

  child.stderr.on('data', (chunk) => {
    const lines = String(chunk).split(/\r?\n/);
    for (const l of lines) if (l.trim()) appendLog(project.id, `[ERR] ${l}`);
  });

  child.on('error', async (err) => {
    appendLog(project.id, `[MHT CLOUD] Runtime error: ${err.message}`);
    entry.child = null;
    entry.startedAt = null;
    await prisma.hostingInstance.upsert({
      where: { projectId: project.id },
      update: { state: 'CRASHED', processId: null, lastError: redactSecrets(err.message), lastLogTail: entry.logs.slice(-20).join('\n') },
      create: { projectId: project.id, state: 'CRASHED', lastError: redactSecrets(err.message) },
    }).catch(() => {});
    await prisma.project.update({
      where: { id: project.id },
      data: { status: 'ERROR' },
    }).catch(() => {});
  });

  child.on('exit', async (code, signal) => {
    const wasManualStop = entry.manualStop;
    entry.manualStop = false;
    entry.child = null;
    entry.startedAt = null;
    entry.ramMb = 0;
    entry.cpuPercent = 0;

    if (wasManualStop) {
      appendLog(project.id, '[MHT CLOUD] Bot stopped cleanly.');
      await prisma.hostingInstance.upsert({
        where: { projectId: project.id },
        update: { state: 'STOPPED', processId: null, cpuPercent: 0, ramMb: 0, uptimeSec: 0, lastLogTail: entry.logs.slice(-20).join('\n') },
        create: { projectId: project.id, state: 'STOPPED' },
      }).catch(() => {});
      await prisma.project.update({
        where: { id: project.id },
        data: { status: 'STOPPED', lastStoppedAt: new Date() },
      }).catch(() => {});
    } else {
      appendLog(project.id, `[MHT CLOUD] Process exited (code=${code}, signal=${signal || 'none'}).`);
      const nextState = code === 0 ? 'STOPPED' : 'CRASHED';
      const nextStatus = code === 0 ? 'STOPPED' : 'ERROR';
      await prisma.hostingInstance.upsert({
        where: { projectId: project.id },
        update: {
          state: nextState,
          processId: null,
          cpuPercent: 0,
          ramMb: 0,
          lastError: code === 0 ? null : `Exited with code ${code}`,
          lastLogTail: entry.logs.slice(-20).join('\n'),
        },
        create: { projectId: project.id, state: nextState, lastError: code === 0 ? null : `Exited with code ${code}` },
      }).catch(() => {});
      await prisma.project.update({
        where: { id: project.id },
        data: { status: nextStatus, lastStoppedAt: new Date() },
      }).catch(() => {});
    }
  });

  await prisma.hostingInstance.upsert({
    where: { projectId: project.id },
    update: {
      processId: child.pid || null,
      state: 'RUNNING',
      cpuPercent: 1.2,
      ramMb: 18,
      uptimeSec: 0,
      lastError: null,
      restartCount: { increment: 1 },
    },
    create: {
      projectId: project.id,
      processId: child.pid || null,
      state: 'RUNNING',
      cpuPercent: 1.2,
      ramMb: 18,
    },
  });

  await prisma.project.update({
    where: { id: project.id },
    data: { status: 'RUNNING', lastStartedAt: new Date() },
  });

  await logActivity({
    userId,
    projectId: project.id,
    action: 'BOT_STARTED',
    category: 'BOT',
    message: `Started Telegram bot "${project.name}" (PID ${child.pid}).`,
  });

  return { mode: 'local', running: true, pid: child.pid };
}

async function stopBotProcess(projectId, userId = null, projectName = 'bot') {
  const entry = botProcesses.get(projectId);
  if (entry && entry.child && entry.child.exitCode === null) {
    entry.manualStop = true;
    const child = entry.child;
    child.kill('SIGTERM');
    await new Promise((resolve) => {
      const timer = setTimeout(() => {
        try { child.kill('SIGKILL'); } catch (_) {}
        resolve();
      }, 3000);
      child.once('exit', () => {
        clearTimeout(timer);
        resolve();
      });
    });
  } else {
    await prisma.hostingInstance.upsert({
      where: { projectId },
      update: { state: 'STOPPED', processId: null, cpuPercent: 0, ramMb: 0, uptimeSec: 0 },
      create: { projectId, state: 'STOPPED' },
    }).catch(() => {});
    await prisma.project.update({
      where: { id: projectId },
      data: { status: 'STOPPED', lastStoppedAt: new Date() },
    }).catch(() => {});
  }

  if (userId) {
    await logActivity({
      userId,
      projectId,
      action: 'BOT_STOPPED',
      category: 'BOT',
      message: `Stopped Telegram bot "${projectName}".`,
    });
  }
}

async function stopAllBots() {
  const ids = Array.from(botProcesses.keys());
  for (const id of ids) {
    const entry = botProcesses.get(id);
    if (entry && entry.child && entry.child.exitCode === null) {
      entry.manualStop = true;
      try { entry.child.kill('SIGTERM'); } catch (_) {}
    }
  }
}

const createBotSchema = z.object({
  name: z.string().trim().min(2, 'Project name must be at least 2 characters.').max(60),
  description: z.string().trim().max(240).optional(),
  entrypoint: z.string().trim().max(80).default('index.js'),
  runtime: z.enum(['node-18', 'node-20', 'node-22']).default('node-20'),
  ramLimitMb: z.number().int().min(64).max(MAX_BOT_RAM_MB).default(256),
  cpuLimitPercent: z.number().int().min(10).max(MAX_BOT_CPU_PERCENT).default(50),
});

const tokenSchema = z.object({
  token: z.string().trim().min(20, 'Please enter a valid Telegram Bot Token.').regex(/^\d{6,}:[A-Za-z0-9_-]{20,}$/, 'Token format should look like 123456789:ABCdefGHIjklMNO...'),
});

const runtimeSchema = z.object({
  entrypoint: z.string().trim().min(1).max(80).optional(),
  runtime: z.enum(['node-18', 'node-20', 'node-22']).optional(),
  ramLimitMb: z.number().int().min(64).max(MAX_BOT_RAM_MB).optional(),
  cpuLimitPercent: z.number().int().min(10).max(MAX_BOT_CPU_PERCENT).optional(),
});

async function getOwnedBot(projectId, user) {
  const where = user.role === 'ADMIN'
    ? { id: projectId, type: 'TELEGRAM_BOT' }
    : { id: projectId, type: 'TELEGRAM_BOT', ownerId: user.id };
  const project = await prisma.project.findFirst({
    where,
    include: { instance: true, envVars: { select: { id: true, key: true, isSecret: true, updatedAt: true } } },
  });
  return project;
}

// POST /api/bots
router.post('/', requireAuth, validate(createBotSchema), asyncHandler(async (req, res) => {
  const count = await prisma.project.count({ where: { ownerId: req.user.id } });
  if (count >= req.user.maxProjects && req.user.role !== 'ADMIN') {
    return res.status(403).json({ error: `Project limit reached (${req.user.maxProjects}). Delete an unused project or contact admin.` });
  }

  const baseSlug = sanitizeSubdomain(`${req.user.username}-${req.validated.name}`) || `bot-${Date.now().toString(36)}`;
  let slug = baseSlug;
  let suffix = 1;
  while (await prisma.project.findFirst({ where: { OR: [{ slug }, { subdomain: slug }] } })) {
    slug = `${baseSlug.slice(0, 40)}-${suffix++}`;
  }

  const project = await prisma.project.create({
    data: {
      name: req.validated.name,
      slug,
      subdomain: slug,
      type: 'TELEGRAM_BOT',
      status: 'STOPPED',
      description: req.validated.description || null,
      runtime: req.validated.runtime,
      entrypoint: req.validated.entrypoint || 'index.js',
      ramLimitMb: req.validated.ramLimitMb,
      cpuLimitPercent: req.validated.cpuLimitPercent,
      ownerId: req.user.id,
      instance: { create: { state: 'STOPPED' } },
    },
    include: { instance: true },
  });

  // Create isolated storage directory
  getProjectDir(project.id);

  await logActivity({
    userId: req.user.id,
    projectId: project.id,
    action: 'BOT_CREATED',
    category: 'BOT',
    message: `Created Telegram bot project "${project.name}".`,
  });

  return res.status(201).json({
    bot: {
      ...project,
      storageBytes: serializeBigInt(project.storageBytes),
      url: buildProjectUrl(project.subdomain),
      workerMode: BOT_WORKER_MODE,
    },
  });
}));

// POST /api/bots/:id/token
router.post('/:id/token', requireAuth, validate(tokenSchema), asyncHandler(async (req, res) => {
  const project = await getOwnedBot(req.params.id, req.user);
  if (!project) return res.status(404).json({ error: 'Bot project not found.' });

  const enc = encryptSecret(req.validated.token);
  await prisma.envVar.upsert({
    where: { projectId_key: { projectId: project.id, key: 'TELEGRAM_BOT_TOKEN' } },
    update: { encryptedValue: enc.encryptedValue, iv: enc.iv, authTag: enc.authTag, isSecret: true },
    create: {
      projectId: project.id,
      key: 'TELEGRAM_BOT_TOKEN',
      encryptedValue: enc.encryptedValue,
      iv: enc.iv,
      authTag: enc.authTag,
      isSecret: true,
    },
  });

  await logActivity({
    userId: req.user.id,
    projectId: project.id,
    action: 'BOT_TOKEN_CONFIGURED',
    category: 'SECURITY',
    message: `Updated encrypted TELEGRAM_BOT_TOKEN for "${project.name}".`,
  });

  return res.json({ ok: true, configured: true, key: 'TELEGRAM_BOT_TOKEN' });
}));

// POST /api/bots/:id/start
router.post('/:id/start', requireAuth, asyncHandler(async (req, res) => {
  const project = await getOwnedBot(req.params.id, req.user);
  if (!project) return res.status(404).json({ error: 'Bot project not found.' });
  const result = await startBotProcess(project, req.user.id);
  return res.json({ ok: true, ...result });
}));

// POST /api/bots/:id/stop
router.post('/:id/stop', requireAuth, asyncHandler(async (req, res) => {
  const project = await getOwnedBot(req.params.id, req.user);
  if (!project) return res.status(404).json({ error: 'Bot project not found.' });
  await stopBotProcess(project.id, req.user.id, project.name);
  return res.json({ ok: true, running: false });
}));

// POST /api/bots/:id/restart
router.post('/:id/restart', requireAuth, asyncHandler(async (req, res) => {
  const project = await getOwnedBot(req.params.id, req.user);
  if (!project) return res.status(404).json({ error: 'Bot project not found.' });
  await stopBotProcess(project.id);
  const result = await startBotProcess(project, req.user.id);
  await logActivity({
    userId: req.user.id,
    projectId: project.id,
    action: 'BOT_RESTARTED',
    category: 'BOT',
    message: `Restarted Telegram bot "${project.name}".`,
  });
  return res.json({ ok: true, ...result });
}));

// PATCH /api/bots/:id/runtime
router.patch('/:id/runtime', requireAuth, validate(runtimeSchema), asyncHandler(async (req, res) => {
  const project = await getOwnedBot(req.params.id, req.user);
  if (!project) return res.status(404).json({ error: 'Bot project not found.' });

  const updated = await prisma.project.update({
    where: { id: project.id },
    data: req.validated,
    include: { instance: true },
  });

  await logActivity({
    userId: req.user.id,
    projectId: project.id,
    action: 'BOT_RUNTIME_UPDATED',
    category: 'BOT',
    message: `Updated runtime settings for "${project.name}".`,
  });

  return res.json({
    bot: { ...updated, storageBytes: serializeBigInt(updated.storageBytes) },
  });
}));

// GET /api/bots/:id/logs
router.get('/:id/logs', requireAuth, asyncHandler(async (req, res) => {
  const project = await getOwnedBot(req.params.id, req.user);
  if (!project) return res.status(404).json({ error: 'Bot project not found.' });

  const entry = botProcesses.get(project.id);
  const liveLogs = entry ? entry.logs : [];
  const persistedTail = project.instance?.lastLogTail ? project.instance.lastLogTail.split('\n').filter(Boolean) : [];
  const logs = liveLogs.length > 0 ? liveLogs : persistedTail;

  return res.json({
    logs,
    live: getLiveProcessInfo(project.id),
    workerMode: BOT_WORKER_MODE,
  });
}));

// GET /api/bots/:id/logs/stream (SSE)
router.get('/:id/logs/stream', requireAuth, asyncHandler(async (req, res) => {
  const project = await getOwnedBot(req.params.id, req.user);
  if (!project) return res.status(404).json({ error: 'Bot project not found.' });

  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders?.();

  const entry = getOrCreateLogEntry(project.id);
  entry.listeners.add(res);

  for (const line of entry.logs.slice(-40)) {
    res.write(`data: ${JSON.stringify({ line })}\n\n`);
  }

  const heartbeat = setInterval(() => {
    try { res.write(': ping\n\n'); } catch (_) {}
  }, 15000);

  req.on('close', () => {
    clearInterval(heartbeat);
    entry.listeners.delete(res);
  });
}));

module.exports = {
  telegramRouter: router,
  stopBotProcess,
  stopAllBots,
  getLiveProcessInfo,
};
