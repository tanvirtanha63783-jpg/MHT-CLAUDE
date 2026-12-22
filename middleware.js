'use strict';

const rateLimit = require('express-rate-limit');
const { prisma, hashToken, APP_DOMAIN } = require('./database');

const SESSION_COOKIE_NAME = 'mht_session';
const SESSION_TTL_MS = 1000 * 60 * 60 * 24 * 14; // 14 days

const apiLimiter = rateLimit({
  windowMs: Number(process.env.RATE_LIMIT_WINDOW_MS || 15 * 60 * 1000),
  max: Number(process.env.RATE_LIMIT_MAX || 300),
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many requests. Please slow down and try again shortly.' },
});

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many authentication attempts. Please wait a few minutes.' },
});

const uploadLimiter = rateLimit({
  windowMs: 10 * 60 * 1000,
  max: 60,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Upload rate limit reached. Please try again in a few minutes.' },
});

function extractSessionToken(req) {
  if (req.cookies && req.cookies[SESSION_COOKIE_NAME]) {
    return req.cookies[SESSION_COOKIE_NAME];
  }
  const authHeader = req.headers.authorization || '';
  if (authHeader.toLowerCase().startsWith('bearer ')) {
    return authHeader.slice(7).trim();
  }
  return null;
}

function setSessionCookie(res, token, expiresAt) {
  res.cookie(SESSION_COOKIE_NAME, token, {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'lax',
    expires: expiresAt,
    path: '/',
  });
}

function clearSessionCookie(res) {
  res.clearCookie(SESSION_COOKIE_NAME, {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'lax',
    path: '/',
  });
}

function csrfOriginCheck(req, res, next) {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
  const origin = req.headers.origin;
  if (!origin) return next();

  const host = (req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim();
  const configuredOrigin = (process.env.CORS_ORIGIN || '').trim();
  try {
    const originUrl = new URL(origin);
    const originHost = originUrl.host;
    if (
      originHost === host ||
      (configuredOrigin && origin === configuredOrigin) ||
      originUrl.hostname === APP_DOMAIN ||
      originUrl.hostname.endsWith(`.${APP_DOMAIN}`) ||
      originUrl.hostname === 'localhost' ||
      originUrl.hostname === '127.0.0.1'
    ) {
      return next();
    }
  } catch (_) {
    // invalid origin header
  }
  return res.status(403).json({ error: 'Cross-site request blocked.' });
}

async function resolveSession(req) {
  const rawToken = extractSessionToken(req);
  if (!rawToken) return null;

  const tokenHash = hashToken(rawToken);
  const session = await prisma.session.findUnique({
    where: { tokenHash },
    include: {
      user: {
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
          updatedAt: true,
        },
      },
    },
  });

  if (!session) return null;
  if (session.expiresAt < new Date()) {
    await prisma.session.delete({ where: { id: session.id } }).catch(() => {});
    return null;
  }
  if (!session.user || session.user.status === 'SUSPENDED') {
    return { session, suspended: true };
  }
  return { session, user: session.user, rawToken };
}

async function requireAuth(req, res, next) {
  try {
    const resolved = await resolveSession(req);
    if (!resolved) {
      return res.status(401).json({ error: 'Authentication required. Please sign in.' });
    }
    if (resolved.suspended) {
      clearSessionCookie(res);
      return res.status(403).json({ error: 'Your account has been suspended. Contact an administrator.' });
    }
    req.user = resolved.user;
    req.session = resolved.session;
    return next();
  } catch (err) {
    return next(err);
  }
}

async function optionalAuth(req, res, next) {
  try {
    const resolved = await resolveSession(req);
    if (resolved && !resolved.suspended) {
      req.user = resolved.user;
      req.session = resolved.session;
    }
    return next();
  } catch (_) {
    return next();
  }
}

function requireAdmin(req, res, next) {
  if (!req.user || req.user.role !== 'ADMIN') {
    return res.status(403).json({ error: 'Administrator privileges required.' });
  }
  return next();
}

function validate(schema) {
  return (req, res, next) => {
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      const firstIssue = parsed.error.issues[0];
      return res.status(400).json({
        error: firstIssue ? firstIssue.message : 'Invalid request payload.',
        details: parsed.error.issues.map((i) => ({ path: i.path.join('.'), message: i.message })),
      });
    }
    req.validated = parsed.data;
    return next();
  };
}

function asyncHandler(fn) {
  return (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
}

function errorHandler(err, req, res, next) {
  if (res.headersSent) return next(err);
  if (err && err.code === 'LIMIT_FILE_SIZE') {
    return res.status(413).json({ error: 'Uploaded file exceeds maximum allowed size.' });
  }
  if (err && err.code === 'P2002') {
    return res.status(409).json({ error: 'A record with that unique value already exists.' });
  }
  if (err && err.code === 'P2025') {
    return res.status(404).json({ error: 'Requested resource was not found.' });
  }
  const status = err.statusCode || err.status || 500;
  const message = status >= 500 && process.env.NODE_ENV === 'production'
    ? 'An internal server error occurred.'
    : (err.message || 'An unexpected error occurred.');
  if (status >= 500) {
    console.error('[server-error]', err);
  }
  return res.status(status).json({ error: message });
}

module.exports = {
  SESSION_COOKIE_NAME,
  SESSION_TTL_MS,
  apiLimiter,
  authLimiter,
  uploadLimiter,
  setSessionCookie,
  clearSessionCookie,
  csrfOriginCheck,
  requireAuth,
  optionalAuth,
  requireAdmin,
  validate,
  asyncHandler,
  errorHandler,
};
