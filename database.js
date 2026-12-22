'use strict';

const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const bcrypt = require('bcryptjs');
const { PrismaClient } = require('@prisma/client');

const prisma = new PrismaClient({
  log: process.env.NODE_ENV === 'production' ? ['error', 'warn'] : ['error', 'warn'],
});

const APP_DOMAIN = (process.env.APP_DOMAIN || 'mht.com').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/+$/, '');
const APP_PROTOCOL = (process.env.APP_PROTOCOL || (process.env.NODE_ENV === 'production' ? 'https' : 'http')).trim().toLowerCase();
const STORAGE_ROOT = path.resolve(
  process.env.STORAGE_ROOT || path.join(os.tmpdir(), 'mht-cloud-storage')
);
const MAX_UPLOAD_MB = Math.max(1, Number(process.env.MAX_UPLOAD_MB || 25));
const DEFAULT_STORAGE_LIMIT_MB = Math.max(10, Number(process.env.DEFAULT_STORAGE_LIMIT_MB || 250));
const DEFAULT_MAX_PROJECTS = Math.max(1, Number(process.env.DEFAULT_MAX_PROJECTS || 10));
const MAX_BOT_RAM_MB = Math.max(64, Number(process.env.MAX_BOT_RAM_MB || 512));
const MAX_BOT_CPU_PERCENT = Math.max(10, Math.min(400, Number(process.env.MAX_BOT_CPU_PERCENT || 100)));
const BOT_WORKER_MODE = (process.env.BOT_WORKER_MODE || 'local').toLowerCase() === 'external' ? 'external' : 'local';

function ensureDir(dirPath) {
  if (!fs.existsSync(dirPath)) {
    fs.mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  }
  return dirPath;
}

function getProjectDir(projectId) {
  const safeId = String(projectId || '').replace(/[^a-zA-Z0-9_-]/g, '');
  if (!safeId) throw new Error('Invalid project ID');
  const root = ensureDir(STORAGE_ROOT);
  const target = path.resolve(root, safeId);
  if (!target.startsWith(root + path.sep)) {
    throw new Error('Blocked unsafe storage path');
  }
  return ensureDir(target);
}

function resolveProjectFile(projectId, relativeName) {
  const base = getProjectDir(projectId);
  const cleaned = String(relativeName || '')
    .replace(/\\/g, '/')
    .replace(/^\/+/, '');
  if (!cleaned || cleaned.includes('\0') || cleaned.split('/').includes('..')) {
    throw new Error('Invalid file path');
  }
  const target = path.resolve(base, cleaned);
  if (target !== base && !target.startsWith(base + path.sep)) {
    throw new Error('Directory traversal blocked');
  }
  return { base, target, relativePath: cleaned };
}

function computeDirSize(dirPath) {
  if (!fs.existsSync(dirPath)) return 0;
  let total = 0;
  const entries = fs.readdirSync(dirPath, { withFileTypes: true });
  for (const entry of entries) {
    const full = path.join(dirPath, entry.name);
    if (entry.isSymbolicLink()) continue;
    if (entry.isDirectory()) {
      total += computeDirSize(full);
    } else if (entry.isFile()) {
      try {
        total += fs.statSync(full).size;
      } catch (_) {
        // ignore vanished file
      }
    }
  }
  return total;
}

function listProjectFiles(dirPath, rootDir = dirPath, acc = []) {
  if (!fs.existsSync(dirPath)) return acc;
  const entries = fs.readdirSync(dirPath, { withFileTypes: true });
  for (const entry of entries) {
    if (entry.isSymbolicLink()) continue;
    const full = path.join(dirPath, entry.name);
    const rel = path.relative(rootDir, full).replace(/\\/g, '/');
    if (entry.isDirectory()) {
      listProjectFiles(full, rootDir, acc);
    } else if (entry.isFile()) {
      const stat = fs.statSync(full);
      const ext = path.extname(entry.name).toLowerCase();
      acc.push({
        name: entry.name,
        path: rel,
        size: stat.size,
        ext,
        modifiedAt: stat.mtime.toISOString(),
        editable: isEditableExtension(ext) || entry.name === '.env.example',
      });
    }
  }
  return acc.sort((a, b) => a.path.localeCompare(b.path));
}

function isEditableExtension(ext) {
  return ['.html', '.htm', '.css', '.js', '.mjs', '.cjs', '.json', '.txt', '.md', '.env', '.example', '.svg', '.xml', '.yml', '.yaml'].includes(ext);
}

function removeProjectDir(projectId) {
  try {
    const root = ensureDir(STORAGE_ROOT);
    const safeId = String(projectId || '').replace(/[^a-zA-Z0-9_-]/g, '');
    if (!safeId) return;
    const target = path.resolve(root, safeId);
    if (target.startsWith(root + path.sep) && fs.existsSync(target)) {
      fs.rmSync(target, { recursive: true, force: true });
    }
  } catch (err) {
    console.error('[storage] failed to clean directory:', err.message);
  }
}

function getEncryptionKey() {
  const raw = process.env.ENCRYPTION_KEY || process.env.SESSION_SECRET || 'mht-cloud-dev-fallback-key-change-me';
  return crypto.createHash('sha256').update(String(raw)).digest();
}

function encryptSecret(plainText) {
  const key = getEncryptionKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(String(plainText), 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return {
    encryptedValue: encrypted.toString('base64'),
    iv: iv.toString('base64'),
    authTag: authTag.toString('base64'),
  };
}

function decryptSecret(encryptedValue, ivB64, authTagB64) {
  const key = getEncryptionKey();
  const iv = Buffer.from(ivB64, 'base64');
  const authTag = Buffer.from(authTagB64, 'base64');
  const encrypted = Buffer.from(encryptedValue, 'base64');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(authTag);
  return Buffer.concat([decipher.update(encrypted), decipher.final()]).toString('utf8');
}

function redactSecrets(text) {
  if (!text) return '';
  return String(text)
    .replace(/\b\d{6,}:[A-Za-z0-9_-]{20,}\b/g, '[REDACTED_BOT_TOKEN]')
    .replace(/(TELEGRAM_BOT_TOKEN\s*[=:]\s*)([^\s"']+)/gi, '$1[REDACTED]')
    .replace(/(BOT_TOKEN\s*[=:]\s*)([^\s"']+)/gi, '$1[REDACTED]')
    .replace(/(DATABASE_URL\s*[=:]\s*)([^\s"']+)/gi, '$1[REDACTED]');
}

function hashToken(token) {
  return crypto.createHash('sha256').update(String(token)).digest('hex');
}

function buildProjectUrl(subdomain) {
  return `${APP_PROTOCOL}://${subdomain}.${APP_DOMAIN}`;
}

function sanitizeSubdomain(raw) {
  return String(raw || '')
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .replace(/--+/g, '-')
    .slice(0, 48);
}

async function logActivity({ userId = null, projectId = null, action, category = 'SYSTEM', severity = 'INFO', message, metadata = null }) {
  try {
    await prisma.activityLog.create({
      data: {
        userId,
        projectId,
        action,
        category,
        severity,
        message: redactSecrets(message).slice(0, 500),
        metadataJson: metadata ? JSON.stringify(metadata).slice(0, 2000) : null,
      },
    });
  } catch (err) {
    console.error('[activity] log failed:', err.message);
  }
}

async function getSetting(key, fallbackValue = null) {
  try {
    const row = await prisma.adminSetting.findUnique({ where: { key } });
    return row ? row.value : fallbackValue;
  } catch (_) {
    return fallbackValue;
  }
}

async function initDatabase() {
  ensureDir(STORAGE_ROOT);
  await prisma.$connect();

  const defaults = [
    { key: 'app_name', value: 'MHT CLOUD', description: 'Platform brand name' },
    { key: 'app_domain', value: APP_DOMAIN, description: 'Base wildcard domain for hosted projects' },
    { key: 'allow_registration', value: String(process.env.ALLOW_REGISTRATION !== 'false'), description: 'Allow new user signups' },
    { key: 'maintenance_mode', value: 'false', description: 'Pause new deployments during maintenance' },
    { key: 'default_storage_limit_mb', value: String(DEFAULT_STORAGE_LIMIT_MB), description: 'Default storage quota per user (MB)' },
    { key: 'default_max_projects', value: String(DEFAULT_MAX_PROJECTS), description: 'Default project limit per user' },
    { key: 'max_upload_mb', value: String(MAX_UPLOAD_MB), description: 'Max single file upload size (MB)' },
    { key: 'max_bot_ram_mb', value: String(MAX_BOT_RAM_MB), description: 'Max memory limit per bot container/process (MB)' },
  ];

  for (const item of defaults) {
    await prisma.adminSetting.upsert({
      where: { key: item.key },
      update: {},
      create: item,
    });
  }

  // Optional bootstrap admin from environment variables
  const adminEmail = (process.env.ADMIN_EMAIL || '').trim().toLowerCase();
  const adminPassword = process.env.ADMIN_PASSWORD || '';
  const adminUsername = (process.env.ADMIN_USERNAME || 'admin').trim().toLowerCase();

  if (adminEmail && adminPassword && adminPassword.length >= 8) {
    const existing = await prisma.user.findUnique({ where: { email: adminEmail } });
    if (!existing) {
      const safeUsername = sanitizeSubdomain(adminUsername) || 'admin';
      const usernameTaken = await prisma.user.findUnique({ where: { username: safeUsername } });
      const finalUsername = usernameTaken ? `${safeUsername}-${crypto.randomInt(100, 999)}` : safeUsername;
      const passwordHash = await bcrypt.hash(adminPassword, 12);
      await prisma.user.create({
        data: {
          username: finalUsername,
          email: adminEmail,
          passwordHash,
          role: 'ADMIN',
          status: 'ACTIVE',
          storageLimitMb: Math.max(DEFAULT_STORAGE_LIMIT_MB, 2000),
          maxProjects: 100,
        },
      });
      console.log(`[db] Bootstrap admin seeded: ${adminEmail}`);
    }
  }

  // Clean expired sessions opportunistically
  await prisma.session.deleteMany({
    where: { expiresAt: { lt: new Date() } },
  }).catch(() => {});
}

function serializeBigInt(value) {
  return typeof value === 'bigint' ? Number(value) : value;
}

module.exports = {
  prisma,
  APP_DOMAIN,
  APP_PROTOCOL,
  STORAGE_ROOT,
  MAX_UPLOAD_MB,
  DEFAULT_STORAGE_LIMIT_MB,
  DEFAULT_MAX_PROJECTS,
  MAX_BOT_RAM_MB,
  MAX_BOT_CPU_PERCENT,
  BOT_WORKER_MODE,
  ensureDir,
  getProjectDir,
  resolveProjectFile,
  computeDirSize,
  listProjectFiles,
  isEditableExtension,
  removeProjectDir,
  encryptSecret,
  decryptSecret,
  redactSecrets,
  hashToken,
  buildProjectUrl,
  sanitizeSubdomain,
  logActivity,
  getSetting,
  initDatabase,
  serializeBigInt,
};
