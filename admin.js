'use strict';

const os = require('os');
const express = require('express');
const { z } = require('zod');
const {
  prisma,
  removeProjectDir,
  logActivity,
  serializeBigInt,
  buildProjectUrl,
} = require('./database');
const { requireAuth, requireAdmin, validate, asyncHandler } = require('./middleware');
const { stopBotProcess, getLiveProcessInfo } = require('./telegram');

const router = express.Router();

router.use(requireAuth, requireAdmin);

// GET /api/admin/overview
router.get('/overview', asyncHandler(async (req, res) => {
  const [totalUsers, activeUsers, totalProjects, runningBots, publishedSites, storageAgg] = await Promise.all([
    prisma.user.count(),
    prisma.user.count({ where: { status: 'ACTIVE' } }),
    prisma.project.count(),
    prisma.project.count({ where: { type: 'TELEGRAM_BOT', status: 'RUNNING' } }),
    prisma.project.count({ where: { type: 'WEBSITE', isPublished: true } }),
    prisma.project.aggregate({ _sum: { storageBytes: true } }),
  ]);

  const totalMem = os.totalmem();
  const freeMem = os.freemem();
  const usedMem = totalMem - freeMem;
  const load = os.loadavg();

  return res.json({
    platform: {
      totalUsers,
      activeUsers,
      suspendedUsers: totalUsers - activeUsers,
      totalProjects,
      runningBots,
      publishedSites,
      totalStorageBytes: serializeBigInt(storageAgg._sum.storageBytes || 0),
    },
    system: {
      platform: os.platform(),
      arch: os.arch(),
      nodeVersion: process.version,
      uptimeSec: Math.floor(process.uptime()),
      cpuCores: os.cpus().length,
      loadAvg1m: Number((load[0] || 0).toFixed(2)),
      memoryUsedMb: Math.round(usedMem / 1024 / 1024),
      memoryTotalMb: Math.round(totalMem / 1024 / 1024),
      memoryPercent: Number(((usedMem / totalMem) * 100).toFixed(1)),
    },
  });
}));

// GET /api/admin/users
router.get('/users', asyncHandler(async (req, res) => {
  const users = await prisma.user.findMany({
    orderBy: { createdAt: 'desc' },
    select: {
      id: true,
      username: true,
      email: true,
      role: true,
      status: true,
      storageLimitMb: true,
      maxProjects: true,
      lastLoginAt: true,
      createdAt: true,
      projects: { select: { id: true, storageBytes: true } },
    },
  });

  return res.json({
    users: users.map((u) => ({
      id: u.id,
      username: u.username,
      email: u.email,
      role: u.role,
      status: u.status,
      storageLimitMb: u.storageLimitMb,
      maxProjects: u.maxProjects,
      lastLoginAt: u.lastLoginAt,
      createdAt: u.createdAt,
      projectsCount: u.projects.length,
      storageUsedBytes: u.projects.reduce((s, p) => s + serializeBigInt(p.storageBytes), 0),
    })),
  });
}));

// PATCH /api/admin/users/:id
router.patch('/users/:id', validate(z.object({
  status: z.enum(['ACTIVE', 'SUSPENDED']).optional(),
  role: z.enum(['USER', 'ADMIN']).optional(),
  storageLimitMb: z.number().int().min(10).max(100000).optional(),
  maxProjects: z.number().int().min(1).max(500).optional(),
})), asyncHandler(async (req, res) => {
  if (req.params.id === req.user.id && req.validated.status === 'SUSPENDED') {
    return res.status(400).json({ error: 'You cannot suspend your own administrator account.' });
  }

  const updated = await prisma.user.update({
    where: { id: req.params.id },
    data: req.validated,
    select: { id: true, username: true, email: true, role: true, status: true, storageLimitMb: true, maxProjects: true },
  });

  if (req.validated.status === 'SUSPENDED') {
    await prisma.session.deleteMany({ where: { userId: updated.id } });
  }

  await logActivity({
    userId: req.user.id,
    action: 'ADMIN_USER_UPDATED',
    category: 'ADMIN',
    message: `Updated user @${updated.username} (${updated.status}, ${updated.role}).`,
  });

  return res.json({ user: updated });
}));

// DELETE /api/admin/users/:id
router.delete('/users/:id', asyncHandler(async (req, res) => {
  if (req.params.id === req.user.id) {
    return res.status(400).json({ error: 'Use Account Settings to delete your own account.' });
  }

  const target = await prisma.user.findUnique({
    where: { id: req.params.id },
    include: { projects: { select: { id: true, type: true } } },
  });
  if (!target) return res.status(404).json({ error: 'User not found.' });

  for (const p of target.projects) {
    if (p.type === 'TELEGRAM_BOT') await stopBotProcess(p.id);
    removeProjectDir(p.id);
  }

  await prisma.user.delete({ where: { id: target.id } });
  await logActivity({
    userId: req.user.id,
    action: 'ADMIN_USER_DELETED',
    category: 'ADMIN',
    severity: 'WARN',
    message: `Deleted user @${target.username} and ${target.projects.length} project(s).`,
  });

  return res.json({ ok: true });
}));

// GET /api/admin/projects
router.get('/projects', asyncHandler(async (req, res) => {
  const projects = await prisma.project.findMany({
    orderBy: { updatedAt: 'desc' },
    include: {
      owner: { select: { id: true, username: true, email: true } },
      instance: true,
    },
  });

  return res.json({
    projects: projects.map((p) => ({
      ...p,
      storageBytes: serializeBigInt(p.storageBytes),
      url: buildProjectUrl(p.subdomain),
      live: p.type === 'TELEGRAM_BOT' ? getLiveProcessInfo(p.id) : null,
    })),
  });
}));

// POST /api/admin/projects/:id/force-stop
router.post('/projects/:id/force-stop', asyncHandler(async (req, res) => {
  const project = await prisma.project.findUnique({ where: { id: req.params.id } });
  if (!project) return res.status(404).json({ error: 'Project not found.' });

  if (project.type === 'TELEGRAM_BOT') {
    await stopBotProcess(project.id);
  } else {
    await prisma.project.update({
      where: { id: project.id },
      data: { isPublished: false, status: 'STOPPED' },
    });
  }

  await logActivity({
    userId: req.user.id,
    projectId: project.id,
    action: 'ADMIN_FORCE_STOP',
    category: 'ADMIN',
    severity: 'WARN',
    message: `Force-stopped project "${project.name}".`,
  });

  return res.json({ ok: true });
}));

// DELETE /api/admin/projects/:id
router.delete('/projects/:id', asyncHandler(async (req, res) => {
  const project = await prisma.project.findUnique({ where: { id: req.params.id } });
  if (!project) return res.status(404).json({ error: 'Project not found.' });

  if (project.type === 'TELEGRAM_BOT') await stopBotProcess(project.id);
  removeProjectDir(project.id);
  await prisma.project.delete({ where: { id: project.id } });

  await logActivity({
    userId: req.user.id,
    action: 'ADMIN_PROJECT_DELETED',
    category: 'ADMIN',
    severity: 'WARN',
    message: `Removed project "${project.name}".`,
  });

  return res.json({ ok: true });
}));

// GET /api/admin/logs
router.get('/logs', asyncHandler(async (req, res) => {
  const category = req.query.category ? String(req.query.category).toUpperCase() : undefined;
  const where = category && category !== 'ALL' ? { category } : {};
  const logs = await prisma.activityLog.findMany({
    where,
    orderBy: { createdAt: 'desc' },
    take: 100,
    include: { user: { select: { username: true } } },
  });
  return res.json({ logs });
}));

// GET /api/admin/settings
router.get('/settings', asyncHandler(async (req, res) => {
  const settings = await prisma.adminSetting.findMany({ orderBy: { key: 'asc' } });
  return res.json({ settings });
}));

// PATCH /api/admin/settings
router.patch('/settings', validate(z.object({
  updates: z.record(z.string(), z.string().max(200)),
})), asyncHandler(async (req, res) => {
  const allowedKeys = new Set([
    'app_name',
    'app_domain',
    'allow_registration',
    'maintenance_mode',
    'default_storage_limit_mb',
    'default_max_projects',
    'max_upload_mb',
    'max_bot_ram_mb',
  ]);

  const saved = [];
  for (const [key, value] of Object.entries(req.validated.updates)) {
    if (!allowedKeys.has(key)) continue;
    const row = await prisma.adminSetting.upsert({
      where: { key },
      update: { value },
      create: { key, value },
    });
    saved.push(row);
  }

  await logActivity({
    userId: req.user.id,
    action: 'ADMIN_SETTINGS_UPDATED',
    category: 'ADMIN',
    message: `Updated ${saved.length} platform setting(s).`,
  });

  return res.json({ ok: true, settings: saved });
}));

module.exports = { adminRouter: router };
