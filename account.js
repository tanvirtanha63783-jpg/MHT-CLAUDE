'use strict';

const crypto = require('crypto');
const express = require('express');
const bcrypt = require('bcryptjs');
const { z } = require('zod');
const {
  prisma,
  hashToken,
  sanitizeSubdomain,
  logActivity,
  getSetting,
  APP_DOMAIN,
  APP_PROTOCOL,
  DEFAULT_STORAGE_LIMIT_MB,
  DEFAULT_MAX_PROJECTS,
  removeProjectDir,
} = require('./database');
const {
  SESSION_TTL_MS,
  authLimiter,
  setSessionCookie,
  clearSessionCookie,
  requireAuth,
  validate,
  asyncHandler,
} = require('./middleware');

const router = express.Router();

const registerSchema = z.object({
  username: z.string().trim().min(3, 'Username must be at least 3 characters.').max(32).regex(/^[a-zA-Z0-9_-]+$/, 'Username may only contain letters, numbers, hyphens, and underscores.'),
  email: z.string().trim().email('Please enter a valid email address.').max(120),
  password: z.string().min(8, 'Password must be at least 8 characters.').max(128),
});

const loginSchema = z.object({
  identifier: z.string().trim().min(1, 'Email or username is required.'),
  password: z.string().min(1, 'Password is required.'),
});

const forgotSchema = z.object({
  email: z.string().trim().email('Please enter a valid email address.'),
});

const resetSchema = z.object({
  email: z.string().trim().email('Valid email is required.'),
  token: z.string().trim().min(16, 'Invalid reset token.'),
  newPassword: z.string().min(8, 'New password must be at least 8 characters.').max(128),
});

const profileSchema = z.object({
  username: z.string().trim().min(3).max(32).regex(/^[a-zA-Z0-9_-]+$/).optional(),
  email: z.string().trim().email().max(120).optional(),
});

const changePasswordSchema = z.object({
  currentPassword: z.string().min(1, 'Current password is required.'),
  newPassword: z.string().min(8, 'New password must be at least 8 characters.').max(128),
});

async function createSessionForUser(req, res, userId) {
  const rawToken = crypto.randomBytes(32).toString('base64url');
  const tokenHash = hashToken(rawToken);
  const expiresAt = new Date(Date.now() + SESSION_TTL_MS);
  const userAgent = String(req.headers['user-agent'] || 'Unknown Device').slice(0, 240);
  const ipAddress = String(req.ip || req.socket?.remoteAddress || '').slice(0, 64);

  await prisma.session.create({
    data: {
      tokenHash,
      userId,
      userAgent,
      ipAddress,
      expiresAt,
    },
  });

  setSessionCookie(res, rawToken, expiresAt);
  return { token: rawToken, expiresAt };
}

function publicUser(user) {
  return {
    id: user.id,
    username: user.username,
    email: user.email,
    role: user.role,
    status: user.status,
    storageLimitMb: user.storageLimitMb,
    maxProjects: user.maxProjects,
    personalDomain: `${APP_PROTOCOL}://${sanitizeSubdomain(user.username)}.${APP_DOMAIN}`,
    lastLoginAt: user.lastLoginAt,
    createdAt: user.createdAt,
  };
}

// POST /api/auth/register
router.post('/auth/register', authLimiter, validate(registerSchema), asyncHandler(async (req, res) => {
  const allowReg = (await getSetting('allow_registration', 'true')) !== 'false';
  if (!allowReg) {
    return res.status(403).json({ error: 'New registrations are currently paused by the administrator.' });
  }

  const email = req.validated.email.toLowerCase();
  const username = sanitizeSubdomain(req.validated.username);
  if (!username || username.length < 3) {
    return res.status(400).json({ error: 'Username must contain at least 3 valid characters.' });
  }

  const existing = await prisma.user.findFirst({
    where: { OR: [{ email }, { username }] },
    select: { email: true, username: true },
  });
  if (existing) {
    return res.status(409).json({
      error: existing.email === email ? 'An account with this email already exists.' : 'That username is already taken.',
    });
  }

  const userCount = await prisma.user.count();
  const defaultStorage = Number(await getSetting('default_storage_limit_mb', String(DEFAULT_STORAGE_LIMIT_MB))) || DEFAULT_STORAGE_LIMIT_MB;
  const defaultMaxProjects = Number(await getSetting('default_max_projects', String(DEFAULT_MAX_PROJECTS))) || DEFAULT_MAX_PROJECTS;
  const passwordHash = await bcrypt.hash(req.validated.password, 12);

  // First registered account becomes ADMIN if no admin exists yet
  const role = userCount === 0 ? 'ADMIN' : 'USER';
  const user = await prisma.user.create({
    data: {
      username,
      email,
      passwordHash,
      role,
      status: 'ACTIVE',
      storageLimitMb: defaultStorage,
      maxProjects: defaultMaxProjects,
      lastLoginAt: new Date(),
    },
  });

  const session = await createSessionForUser(req, res, user.id);
  await logActivity({
    userId: user.id,
    action: 'USER_REGISTERED',
    category: 'AUTH',
    message: `Account @${user.username} joined MHT CLOUD${role === 'ADMIN' ? ' (Bootstrap Admin)' : ''}.`,
  });

  return res.status(201).json({
    user: publicUser(user),
    expiresAt: session.expiresAt,
  });
}));

// POST /api/auth/login
router.post('/auth/login', authLimiter, validate(loginSchema), asyncHandler(async (req, res) => {
  const rawId = req.validated.identifier.toLowerCase();
  const user = await prisma.user.findFirst({
    where: {
      OR: [{ email: rawId }, { username: rawId }],
    },
  });

  if (!user) {
    return res.status(401).json({ error: 'Invalid credentials. Please check your email/username and password.' });
  }

  const valid = await bcrypt.compare(req.validated.password, user.passwordHash);
  if (!valid) {
    return res.status(401).json({ error: 'Invalid credentials. Please check your email/username and password.' });
  }

  if (user.status === 'SUSPENDED') {
    return res.status(403).json({ error: 'This account is suspended. Please contact support.' });
  }

  await prisma.user.update({
    where: { id: user.id },
    data: { lastLoginAt: new Date() },
  });

  const session = await createSessionForUser(req, res, user.id);
  await logActivity({
    userId: user.id,
    action: 'USER_LOGIN',
    category: 'AUTH',
    message: `Signed in from ${String(req.ip || 'unknown IP')}.`,
  });

  return res.json({
    user: publicUser(user),
    expiresAt: session.expiresAt,
  });
}));

// POST /api/auth/logout
router.post('/auth/logout', asyncHandler(async (req, res) => {
  const rawCookie = req.cookies?.mht_session;
  if (rawCookie) {
    await prisma.session.deleteMany({ where: { tokenHash: hashToken(rawCookie) } }).catch(() => {});
  }
  clearSessionCookie(res);
  return res.json({ ok: true });
}));

// GET /api/auth/me
router.get('/auth/me', requireAuth, asyncHandler(async (req, res) => {
  const domainSetting = await getSetting('app_domain', APP_DOMAIN);
  const projectAgg = await prisma.project.aggregate({
    where: { ownerId: req.user.id },
    _count: { id: true },
    _sum: { storageBytes: true },
  });

  return res.json({
    user: publicUser(req.user),
    usage: {
      projectsCount: projectAgg._count.id || 0,
      storageBytes: Number(projectAgg._sum.storageBytes || 0),
      storageLimitBytes: req.user.storageLimitMb * 1024 * 1024,
    },
    platform: {
      name: 'MHT CLOUD',
      domain: domainSetting || APP_DOMAIN,
      protocol: APP_PROTOCOL,
    },
  });
}));

// POST /api/auth/forgot-password
router.post('/auth/forgot-password', authLimiter, validate(forgotSchema), asyncHandler(async (req, res) => {
  const email = req.validated.email.toLowerCase();
  const user = await prisma.user.findUnique({ where: { email } });

  const genericMessage = 'If an account matches that email, a password reset token has been generated.';
  if (!user) {
    return res.json({ ok: true, message: genericMessage });
  }

  const rawResetToken = crypto.randomBytes(24).toString('base64url');
  const tokenHash = hashToken(rawResetToken);
  const expiresAt = new Date(Date.now() + 60 * 60 * 1000); // 1 hour

  await prisma.user.update({
    where: { id: user.id },
    data: {
      resetTokenHash: tokenHash,
      resetTokenExpires: expiresAt,
    },
  });

  await logActivity({
    userId: user.id,
    action: 'PASSWORD_RESET_REQUESTED',
    category: 'AUTH',
    message: 'Password reset token generated.',
  });

  // In production without an SMTP provider configured, avoid leaking reset token via API.
  const response = {
    ok: true,
    message: genericMessage,
    smtpConfigured: Boolean(process.env.SMTP_HOST),
  };
  if (process.env.NODE_ENV !== 'production') {
    response.devResetToken = rawResetToken;
  }
  return res.json(response);
}));

// POST /api/auth/reset-password
router.post('/auth/reset-password', authLimiter, validate(resetSchema), asyncHandler(async (req, res) => {
  const email = req.validated.email.toLowerCase();
  const user = await prisma.user.findUnique({ where: { email } });

  if (
    !user ||
    !user.resetTokenHash ||
    !user.resetTokenExpires ||
    user.resetTokenExpires < new Date() ||
    user.resetTokenHash !== hashToken(req.validated.token)
  ) {
    return res.status(400).json({ error: 'Invalid or expired reset token.' });
  }

  const passwordHash = await bcrypt.hash(req.validated.newPassword, 12);
  await prisma.$transaction([
    prisma.user.update({
      where: { id: user.id },
      data: { passwordHash, resetTokenHash: null, resetTokenExpires: null },
    }),
    prisma.session.deleteMany({ where: { userId: user.id } }),
  ]);

  await logActivity({
    userId: user.id,
    action: 'PASSWORD_RESET_COMPLETED',
    category: 'AUTH',
    message: 'Password was reset and active sessions were revoked.',
  });

  return res.json({ ok: true, message: 'Password updated. Please sign in with your new password.' });
}));

// PATCH /api/account/profile
router.patch('/account/profile', requireAuth, validate(profileSchema), asyncHandler(async (req, res) => {
  const data = {};
  if (req.validated.username !== undefined) {
    const clean = sanitizeSubdomain(req.validated.username);
    if (!clean || clean.length < 3) {
      return res.status(400).json({ error: 'Username must contain at least 3 valid characters.' });
    }
    const existing = await prisma.user.findFirst({
      where: { username: clean, NOT: { id: req.user.id } },
    });
    if (existing) {
      return res.status(409).json({ error: 'Username is already in use.' });
    }
    data.username = clean;
  }
  if (req.validated.email !== undefined) {
    const cleanEmail = req.validated.email.toLowerCase();
    const existing = await prisma.user.findFirst({
      where: { email: cleanEmail, NOT: { id: req.user.id } },
    });
    if (existing) {
      return res.status(409).json({ error: 'Email is already registered.' });
    }
    data.email = cleanEmail;
  }

  const updated = await prisma.user.update({
    where: { id: req.user.id },
    data,
  });

  await logActivity({
    userId: req.user.id,
    action: 'PROFILE_UPDATED',
    category: 'ACCOUNT',
    message: 'Updated account profile settings.',
  });

  return res.json({ user: publicUser(updated) });
}));

// POST /api/account/change-password
router.post('/account/change-password', requireAuth, validate(changePasswordSchema), asyncHandler(async (req, res) => {
  const user = await prisma.user.findUnique({ where: { id: req.user.id } });
  const valid = await bcrypt.compare(req.validated.currentPassword, user.passwordHash);
  if (!valid) {
    return res.status(400).json({ error: 'Current password is incorrect.' });
  }

  const passwordHash = await bcrypt.hash(req.validated.newPassword, 12);
  await prisma.user.update({
    where: { id: req.user.id },
    data: { passwordHash },
  });

  await logActivity({
    userId: req.user.id,
    action: 'PASSWORD_CHANGED',
    category: 'SECURITY',
    message: 'Account password changed.',
  });

  return res.json({ ok: true, message: 'Password updated successfully.' });
}));

// GET /api/account/sessions
router.get('/account/sessions', requireAuth, asyncHandler(async (req, res) => {
  const sessions = await prisma.session.findMany({
    where: { userId: req.user.id, expiresAt: { gt: new Date() } },
    orderBy: { createdAt: 'desc' },
    select: { id: true, userAgent: true, ipAddress: true, createdAt: true, expiresAt: true },
  });

  return res.json({
    sessions: sessions.map((s) => ({
      ...s,
      current: s.id === req.session.id,
    })),
  });
}));

// DELETE /api/account/sessions/:id
router.delete('/account/sessions/:id', requireAuth, asyncHandler(async (req, res) => {
  const deleted = await prisma.session.deleteMany({
    where: { id: req.params.id, userId: req.user.id },
  });
  if (deleted.count === 0) {
    return res.status(404).json({ error: 'Session not found.' });
  }
  if (req.params.id === req.session.id) {
    clearSessionCookie(res);
  }
  return res.json({ ok: true });
}));

// DELETE /api/account
router.delete('/account', requireAuth, asyncHandler(async (req, res) => {
  const password = String(req.body?.password || '');
  const user = await prisma.user.findUnique({
    where: { id: req.user.id },
    include: { projects: { select: { id: true } } },
  });
  if (!user) return res.status(404).json({ error: 'Account not found.' });

  const valid = await bcrypt.compare(password, user.passwordHash);
  if (!valid) {
    return res.status(400).json({ error: 'Password confirmation failed.' });
  }

  for (const project of user.projects) {
    removeProjectDir(project.id);
  }

  await prisma.user.delete({ where: { id: user.id } });
  clearSessionCookie(res);
  return res.json({ ok: true, message: 'Account and associated projects deleted.' });
}));

module.exports = { accountRouter: router, publicUser };
