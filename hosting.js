'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const express = require('express');
const multer = require('multer');
const AdmZip = require('adm-zip');
const { z } = require('zod');
const {
  prisma,
  APP_DOMAIN,
  APP_PROTOCOL,
  MAX_UPLOAD_MB,
  BOT_WORKER_MODE,
  getProjectDir,
  resolveProjectFile,
  computeDirSize,
  listProjectFiles,
  isEditableExtension,
  removeProjectDir,
  encryptSecret,
  buildProjectUrl,
  logActivity,
  serializeBigInt,
} = require('./database');
const { requireAuth, uploadLimiter, validate, asyncHandler } = require('./middleware');
const { stopBotProcess, getLiveProcessInfo } = require('./telegram');

const router = express.Router();

const ALLOWED_EXTENSIONS = new Set([
  '.js', '.mjs', '.cjs', '.json', '.example', '.env', '.txt', '.md', '.zip',
  '.html', '.htm', '.css', '.svg', '.png', '.jpg', '.jpeg', '.webp', '.gif', '.ico',
  '.woff', '.woff2', '.xml', '.yml', '.yaml',
]);

const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: MAX_UPLOAD_MB * 1024 * 1024,
    files: 15,
  },
});

function serializeProject(project) {
  const live = project.type === 'TELEGRAM_BOT' ? getLiveProcessInfo(project.id) : null;
  return {
    id: project.id,
    name: project.name,
    slug: project.slug,
    subdomain: project.subdomain,
    type: project.type,
    status: project.status,
    description: project.description,
    runtime: project.runtime,
    entrypoint: project.entrypoint,
    storageBytes: serializeBigInt(project.storageBytes),
    cpuLimitPercent: project.cpuLimitPercent,
    ramLimitMb: project.ramLimitMb,
    isPublished: project.isPublished,
    url: buildProjectUrl(project.subdomain),
    previewUrl: project.type === 'WEBSITE' ? `/api/websites/${project.id}/preview/` : null,
    lastDeployedAt: project.lastDeployedAt,
    lastStartedAt: project.lastStartedAt,
    lastStoppedAt: project.lastStoppedAt,
    createdAt: project.createdAt,
    updatedAt: project.updatedAt,
    instance: project.instance || null,
    live,
    hasBotToken: Array.isArray(project.envVars)
      ? project.envVars.some((e) => e.key === 'TELEGRAM_BOT_TOKEN')
      : undefined,
  };
}

async function getOwnedProject(projectId, user) {
  const where = user.role === 'ADMIN' ? { id: projectId } : { id: projectId, ownerId: user.id };
  return prisma.project.findFirst({
    where,
    include: {
      instance: true,
      envVars: { select: { id: true, key: true, isSecret: true, updatedAt: true } },
    },
  });
}

async function refreshProjectStorage(projectId) {
  const dir = getProjectDir(projectId);
  const bytes = computeDirSize(dir);
  await prisma.project.update({
    where: { id: projectId },
    data: { storageBytes: BigInt(bytes) },
  });
  return bytes;
}

function safeExtractZip(zipBuffer, projectId, maxTotalBytes) {
  const zip = new AdmZip(zipBuffer);
  const entries = zip.getEntries();
  if (entries.length > 500) {
    throw Object.assign(new Error('ZIP archive contains too many files (max 500).'), { statusCode: 400 });
  }

  let extractedBytes = 0;
  let extractedCount = 0;

  for (const entry of entries) {
    if (entry.isDirectory) continue;
    const rawName = String(entry.entryName || '').replace(/\\/g, '/').replace(/^\/+/, '');
    if (!rawName || rawName.includes('__MACOSX') || rawName.split('/').includes('..') || rawName.includes('\0')) {
      continue;
    }
    const ext = path.extname(rawName).toLowerCase();
    const baseName = path.basename(rawName);
    if (!ALLOWED_EXTENSIONS.has(ext) && baseName !== '.env.example') {
      continue;
    }

    const data = entry.getData();
    extractedBytes += data.length;
    if (extractedBytes > maxTotalBytes) {
      throw Object.assign(new Error('Extracted ZIP exceeds your available storage quota.'), { statusCode: 413 });
    }

    const { target } = resolveProjectFile(projectId, rawName);
    fs.mkdirSync(path.dirname(target), { recursive: true, mode: 0o700 });
    fs.writeFileSync(target, data);
    extractedCount++;
  }

  return { extractedCount, extractedBytes };
}

// GET /api/dashboard/overview
router.get('/dashboard/overview', requireAuth, asyncHandler(async (req, res) => {
  const projects = await prisma.project.findMany({
    where: { ownerId: req.user.id },
    include: {
      instance: true,
      envVars: { select: { key: true } },
    },
    orderBy: { updatedAt: 'desc' },
  });

  const activity = await prisma.activityLog.findMany({
    where: { userId: req.user.id },
    orderBy: { createdAt: 'desc' },
    take: 12,
  });

  let totalStorageBytes = 0;
  let activeHosting = 0;
  let botsCount = 0;
  let websitesCount = 0;
  let totalCpu = 0;
  let totalRamMb = 0;

  for (const p of projects) {
    totalStorageBytes += serializeBigInt(p.storageBytes);
    if (p.type === 'TELEGRAM_BOT') botsCount++;
    if (p.type === 'WEBSITE') websitesCount++;
    if (p.status === 'RUNNING' || p.status === 'PUBLISHED') activeHosting++;

    if (p.type === 'TELEGRAM_BOT') {
      const live = getLiveProcessInfo(p.id);
      if (live.running) {
        totalCpu += live.cpuPercent;
        totalRamMb += live.ramMb;
      }
    }
  }

  const hostTotalMemMb = Math.round(os.totalmem() / 1024 / 1024);
  const storageLimitBytes = req.user.storageLimitMb * 1024 * 1024;

  return res.json({
    stats: {
      totalProjects: projects.length,
      activeHosting,
      telegramBots: botsCount,
      websites: websitesCount,
      storageUsedBytes: totalStorageBytes,
      storageLimitBytes,
      cpuUsagePercent: Math.min(100, Number(totalCpu.toFixed(1))),
      ramUsedMb: Number(totalRamMb.toFixed(1)),
      ramLimitMb: Math.max(256, botsCount * 256 || 256),
      hostTotalMemMb,
    },
    recentActivity: activity,
    projects: projects.slice(0, 6).map(serializeProject),
    platform: {
      domain: APP_DOMAIN,
      protocol: APP_PROTOCOL,
      workerMode: BOT_WORKER_MODE,
      personalDomain: `${APP_PROTOCOL}://${req.user.username}.${APP_DOMAIN}`,
    },
  });
}));

// GET /api/projects
router.get('/projects', requireAuth, asyncHandler(async (req, res) => {
  const typeFilter = req.query.type;
  const where = { ownerId: req.user.id };
  if (typeFilter === 'TELEGRAM_BOT' || typeFilter === 'WEBSITE') {
    where.type = typeFilter;
  }

  const projects = await prisma.project.findMany({
    where,
    include: {
      instance: true,
      envVars: { select: { id: true, key: true, isSecret: true, updatedAt: true } },
    },
    orderBy: { createdAt: 'desc' },
  });

  return res.json({ projects: projects.map(serializeProject) });
}));

// GET /api/projects/:id
router.get('/projects/:id', requireAuth, asyncHandler(async (req, res) => {
  const project = await getOwnedProject(req.params.id, req.user);
  if (!project) return res.status(404).json({ error: 'Project not found.' });
  return res.json({ project: serializeProject(project) });
}));

// PATCH /api/projects/:id
router.patch('/projects/:id', requireAuth, validate(z.object({
  name: z.string().trim().min(2).max(60).optional(),
  description: z.string().trim().max(240).optional(),
})), asyncHandler(async (req, res) => {
  const project = await getOwnedProject(req.params.id, req.user);
  if (!project) return res.status(404).json({ error: 'Project not found.' });

  const updated = await prisma.project.update({
    where: { id: project.id },
    data: req.validated,
    include: { instance: true, envVars: { select: { id: true, key: true, isSecret: true, updatedAt: true } } },
  });
  return res.json({ project: serializeProject(updated) });
}));

// DELETE /api/projects/:id
router.delete('/projects/:id', requireAuth, asyncHandler(async (req, res) => {
  const project = await getOwnedProject(req.params.id, req.user);
  if (!project) return res.status(404).json({ error: 'Project not found.' });

  if (project.type === 'TELEGRAM_BOT') {
    await stopBotProcess(project.id);
  }
  removeProjectDir(project.id);
  await prisma.project.delete({ where: { id: project.id } });

  await logActivity({
    userId: req.user.id,
    action: 'PROJECT_DELETED',
    category: project.type === 'TELEGRAM_BOT' ? 'BOT' : 'WEB',
    message: `Deleted ${project.type === 'TELEGRAM_BOT' ? 'bot' : 'website'} "${project.name}".`,
  });

  return res.json({ ok: true });
}));

// GET /api/projects/:id/files
router.get('/projects/:id/files', requireAuth, asyncHandler(async (req, res) => {
  const project = await getOwnedProject(req.params.id, req.user);
  if (!project) return res.status(404).json({ error: 'Project not found.' });
  const dir = getProjectDir(project.id);
  const files = listProjectFiles(dir);
  const totalBytes = files.reduce((sum, f) => sum + f.size, 0);
  return res.json({ files, totalBytes });
}));

// POST /api/projects/:id/files/upload
router.post('/projects/:id/files/upload', requireAuth, uploadLimiter, upload.array('files', 15), asyncHandler(async (req, res) => {
  const project = await getOwnedProject(req.params.id, req.user);
  if (!project) return res.status(404).json({ error: 'Project not found.' });

  const uploaded = req.files || [];
  if (uploaded.length === 0) {
    return res.status(400).json({ error: 'No files selected for upload.' });
  }

  const agg = await prisma.project.aggregate({
    where: { ownerId: req.user.id },
    _sum: { storageBytes: true },
  });
  const usedBytes = serializeBigInt(agg._sum.storageBytes || 0);
  const limitBytes = req.user.storageLimitMb * 1024 * 1024;
  const remainingBytes = Math.max(0, limitBytes - usedBytes);

  const autoExtract = req.body?.extractZip === 'true' || req.body?.extractZip === true;
  const saved = [];
  let extractedTotal = 0;

  for (const file of uploaded) {
    const cleanName = path.basename(file.originalname || 'file').replace(/[^\w.\-]/g, '_');
    const ext = path.extname(cleanName).toLowerCase();
    if (!ALLOWED_EXTENSIONS.has(ext) && cleanName !== '.env.example') {
      return res.status(400).json({ error: `File type "${ext || cleanName}" is not allowed.` });
    }
    if (file.size > remainingBytes && req.user.role !== 'ADMIN') {
      return res.status(413).json({ error: 'Upload exceeds your account storage quota.' });
    }

    if (ext === '.zip' && autoExtract) {
      const result = safeExtractZip(file.buffer, project.id, Math.max(remainingBytes, 5 * 1024 * 1024));
      extractedTotal += result.extractedCount;
      saved.push({ name: cleanName, extracted: result.extractedCount, size: file.size });
    } else {
      const { target, relativePath } = resolveProjectFile(project.id, cleanName);
      fs.writeFileSync(target, file.buffer);
      saved.push({ name: relativePath, size: file.size });
    }
  }

  const storageBytes = await refreshProjectStorage(project.id);
  await logActivity({
    userId: req.user.id,
    projectId: project.id,
    action: 'FILES_UPLOADED',
    category: 'FILES',
    message: `Uploaded ${saved.length} file(s)${extractedTotal ? ` (extracted ${extractedTotal})` : ''} to "${project.name}".`,
  });

  return res.status(201).json({ ok: true, saved, storageBytes });
}));

// GET /api/projects/:id/files/content
router.get('/projects/:id/files/content', requireAuth, asyncHandler(async (req, res) => {
  const project = await getOwnedProject(req.params.id, req.user);
  if (!project) return res.status(404).json({ error: 'Project not found.' });

  const filePath = String(req.query.path || req.query.name || '');
  const { target, relativePath } = resolveProjectFile(project.id, filePath);
  if (!fs.existsSync(target) || !fs.statSync(target).isFile()) {
    return res.status(404).json({ error: 'File not found.' });
  }
  const ext = path.extname(target).toLowerCase();
  if (!isEditableExtension(ext) && path.basename(target) !== '.env.example') {
    return res.status(400).json({ error: 'This file type is binary and cannot be edited as text.' });
  }
  const content = fs.readFileSync(target, 'utf8');
  return res.json({ path: relativePath, content });
}));

// PUT /api/projects/:id/files/content
router.put('/projects/:id/files/content', requireAuth, validate(z.object({
  path: z.string().trim().min(1).max(200),
  content: z.string().max(1024 * 1024 * 2),
})), asyncHandler(async (req, res) => {
  const project = await getOwnedProject(req.params.id, req.user);
  if (!project) return res.status(404).json({ error: 'Project not found.' });

  const { target, relativePath } = resolveProjectFile(project.id, req.validated.path);
  const ext = path.extname(target).toLowerCase();
  if (!isEditableExtension(ext) && path.basename(target) !== '.env.example') {
    return res.status(400).json({ error: 'Unsupported editable file type.' });
  }

  fs.mkdirSync(path.dirname(target), { recursive: true, mode: 0o700 });
  fs.writeFileSync(target, req.validated.content, 'utf8');
  const storageBytes = await refreshProjectStorage(project.id);

  await logActivity({
    userId: req.user.id,
    projectId: project.id,
    action: 'FILE_EDITED',
    category: 'FILES',
    message: `Edited "${relativePath}" in "${project.name}".`,
  });

  return res.json({ ok: true, path: relativePath, storageBytes });
}));

// GET /api/projects/:id/files/download
router.get('/projects/:id/files/download', requireAuth, asyncHandler(async (req, res) => {
  const project = await getOwnedProject(req.params.id, req.user);
  if (!project) return res.status(404).json({ error: 'Project not found.' });

  const { target, relativePath } = resolveProjectFile(project.id, String(req.query.path || req.query.name || ''));
  if (!fs.existsSync(target) || !fs.statSync(target).isFile()) {
    return res.status(404).json({ error: 'File not found.' });
  }
  return res.download(target, path.basename(relativePath));
}));

// PATCH /api/projects/:id/files/rename
router.patch('/projects/:id/files/rename', requireAuth, validate(z.object({
  oldPath: z.string().trim().min(1).max(200),
  newPath: z.string().trim().min(1).max(200),
})), asyncHandler(async (req, res) => {
  const project = await getOwnedProject(req.params.id, req.user);
  if (!project) return res.status(404).json({ error: 'Project not found.' });

  const src = resolveProjectFile(project.id, req.validated.oldPath);
  const dst = resolveProjectFile(project.id, req.validated.newPath);
  if (!fs.existsSync(src.target)) {
    return res.status(404).json({ error: 'Source file not found.' });
  }
  fs.mkdirSync(path.dirname(dst.target), { recursive: true, mode: 0o700 });
  fs.renameSync(src.target, dst.target);
  return res.json({ ok: true, path: dst.relativePath });
}));

// POST /api/projects/:id/files/extract
router.post('/projects/:id/files/extract', requireAuth, validate(z.object({
  path: z.string().trim().min(1).max(200),
})), asyncHandler(async (req, res) => {
  const project = await getOwnedProject(req.params.id, req.user);
  if (!project) return res.status(404).json({ error: 'Project not found.' });

  const { target, relativePath } = resolveProjectFile(project.id, req.validated.path);
  if (!fs.existsSync(target) || path.extname(target).toLowerCase() !== '.zip') {
    return res.status(400).json({ error: 'Select a valid .zip file to extract.' });
  }

  const maxExtractBytes = Math.max(5, req.user.storageLimitMb) * 1024 * 1024;
  const result = safeExtractZip(fs.readFileSync(target), project.id, maxExtractBytes);
  const storageBytes = await refreshProjectStorage(project.id);

  await logActivity({
    userId: req.user.id,
    projectId: project.id,
    action: 'ZIP_EXTRACTED',
    category: 'FILES',
    message: `Extracted ${result.extractedCount} file(s) from "${relativePath}".`,
  });

  return res.json({ ok: true, ...result, storageBytes });
}));

// DELETE /api/projects/:id/files
router.delete('/projects/:id/files', requireAuth, asyncHandler(async (req, res) => {
  const project = await getOwnedProject(req.params.id, req.user);
  if (!project) return res.status(404).json({ error: 'Project not found.' });

  const filePath = String(req.query.path || req.query.name || req.body?.path || '');
  const { target, relativePath } = resolveProjectFile(project.id, filePath);
  if (!fs.existsSync(target)) {
    return res.status(404).json({ error: 'File not found.' });
  }
  fs.rmSync(target, { force: true });
  const storageBytes = await refreshProjectStorage(project.id);

  await logActivity({
    userId: req.user.id,
    projectId: project.id,
    action: 'FILE_DELETED',
    category: 'FILES',
    message: `Deleted "${relativePath}" from "${project.name}".`,
  });

  return res.json({ ok: true, storageBytes });
}));

// ENV VARS (Secrets are NEVER returned in plaintext)
router.get('/projects/:id/env', requireAuth, asyncHandler(async (req, res) => {
  const project = await getOwnedProject(req.params.id, req.user);
  if (!project) return res.status(404).json({ error: 'Project not found.' });

  const vars = await prisma.envVar.findMany({
    where: { projectId: project.id },
    orderBy: { key: 'asc' },
    select: { id: true, key: true, isSecret: true, updatedAt: true },
  });
  return res.json({
    envVars: vars.map((v) => ({ ...v, valueMasked: '••••••••••••' })),
  });
}));

router.post('/projects/:id/env', requireAuth, validate(z.object({
  key: z.string().trim().min(1).max(64).regex(/^[A-Z_][A-Z0-9_]*$/, 'Env key must be UPPER_SNAKE_CASE (e.g. API_KEY).'),
  value: z.string().min(1).max(4000),
})), asyncHandler(async (req, res) => {
  const project = await getOwnedProject(req.params.id, req.user);
  if (!project) return res.status(404).json({ error: 'Project not found.' });

  const enc = encryptSecret(req.validated.value);
  const envVar = await prisma.envVar.upsert({
    where: { projectId_key: { projectId: project.id, key: req.validated.key } },
    update: { encryptedValue: enc.encryptedValue, iv: enc.iv, authTag: enc.authTag, isSecret: true },
    create: {
      projectId: project.id,
      key: req.validated.key,
      encryptedValue: enc.encryptedValue,
      iv: enc.iv,
      authTag: enc.authTag,
      isSecret: true,
    },
    select: { id: true, key: true, isSecret: true, updatedAt: true },
  });

  await logActivity({
    userId: req.user.id,
    projectId: project.id,
    action: 'ENV_UPDATED',
    category: 'SECURITY',
    message: `Set encrypted variable ${envVar.key} on "${project.name}".`,
  });

  return res.status(201).json({ envVar: { ...envVar, valueMasked: '••••••••••••' } });
}));

router.delete('/projects/:id/env/:envId', requireAuth, asyncHandler(async (req, res) => {
  const project = await getOwnedProject(req.params.id, req.user);
  if (!project) return res.status(404).json({ error: 'Project not found.' });

  await prisma.envVar.deleteMany({
    where: { id: req.params.envId, projectId: project.id },
  });
  return res.json({ ok: true });
}));

// GET /api/projects/:id/deployments
router.get('/projects/:id/deployments', requireAuth, asyncHandler(async (req, res) => {
  const project = await getOwnedProject(req.params.id, req.user);
  if (!project) return res.status(404).json({ error: 'Project not found.' });

  const deployments = await prisma.deployment.findMany({
    where: { projectId: project.id },
    orderBy: { createdAt: 'desc' },
    take: 25,
  });
  return res.json({ deployments });
}));

// GET /api/activity
router.get('/activity', requireAuth, asyncHandler(async (req, res) => {
  const logs = await prisma.activityLog.findMany({
    where: { userId: req.user.id },
    orderBy: { createdAt: 'desc' },
    take: 50,
  });
  return res.json({ activity: logs });
}));

module.exports = {
  hostingRouter: router,
  refreshProjectStorage,
  serializeProject,
};
