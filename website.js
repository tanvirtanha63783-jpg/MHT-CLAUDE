'use strict';

const fs = require('fs');
const path = require('path');
const express = require('express');
const { z } = require('zod');
const {
  prisma,
  APP_DOMAIN,
  APP_PROTOCOL,
  getProjectDir,
  resolveProjectFile,
  sanitizeSubdomain,
  buildProjectUrl,
  logActivity,
  serializeBigInt,
} = require('./database');
const { requireAuth, validate, asyncHandler } = require('./middleware');

const router = express.Router();

const MIME_MAP = {
  '.html': 'text/html; charset=utf-8',
  '.htm': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.gif': 'image/gif',
  '.ico': 'image/x-icon',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
  '.txt': 'text/plain; charset=utf-8',
  '.xml': 'application/xml; charset=utf-8',
};

const createSiteSchema = z.object({
  name: z.string().trim().min(2, 'Website name must be at least 2 characters.').max(60),
  subdomain: z.string().trim().min(2).max(48).optional(),
  description: z.string().trim().max(240).optional(),
});

async function getOwnedSite(projectId, user) {
  const where = user.role === 'ADMIN'
    ? { id: projectId, type: 'WEBSITE' }
    : { id: projectId, type: 'WEBSITE', ownerId: user.id };
  return prisma.project.findFirst({ where, include: { deployments: { orderBy: { createdAt: 'desc' }, take: 5 } } });
}

function sendStaticFileSafely(res, projectId, reqPath) {
  const rel = (!reqPath || reqPath === '/') ? 'index.html' : reqPath.replace(/^\/+/, '');
  let target;
  try {
    target = resolveProjectFile(projectId, rel).target;
  } catch (_) {
    return res.status(400).send('Invalid path');
  }
  if (!fs.existsSync(target) || fs.statSync(target).isDirectory()) {
    const fallback = path.join(getProjectDir(projectId), 'index.html');
    if (fs.existsSync(fallback) && !path.extname(rel)) {
      target = fallback;
    } else {
      return res.status(404).send('File not found on MHT CLOUD');
    }
  }
  const ext = path.extname(target).toLowerCase();
  res.setHeader('Content-Type', MIME_MAP[ext] || 'application/octet-stream');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Content-Security-Policy', "default-src 'self' 'unsafe-inline' data: blob: https:; frame-ancestors 'self';");
  return res.sendFile(target);
}

// POST /api/websites
router.post('/', requireAuth, validate(createSiteSchema), asyncHandler(async (req, res) => {
  const count = await prisma.project.count({ where: { ownerId: req.user.id } });
  if (count >= req.user.maxProjects && req.user.role !== 'ADMIN') {
    return res.status(403).json({ error: `Project limit reached (${req.user.maxProjects}).` });
  }

  const preferred = req.validated.subdomain
    ? sanitizeSubdomain(req.validated.subdomain)
    : sanitizeSubdomain(`${req.user.username}-${req.validated.name}`);
  const baseSlug = preferred && preferred.length >= 2 ? preferred : `site-${Date.now().toString(36)}`;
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
      type: 'WEBSITE',
      status: 'STOPPED',
      description: req.validated.description || null,
      runtime: 'static-web',
      entrypoint: 'index.html',
      ownerId: req.user.id,
      instance: { create: { state: 'STOPPED' } },
    },
  });

  // Seed a clean starter index.html so preview works immediately
  const dir = getProjectDir(project.id);
  const starterHtml = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${project.name} — Hosted on MHT CLOUD</title>
  <style>
    body { margin: 0; min-height: 100vh; display: grid; place-items: center; background: #070b14; color: #f8fafc; font-family: -apple-system, BlinkMacSystemFont, 'SF Pro Display', sans-serif; }
    .card { padding: 36px 40px; border-radius: 24px; background: rgba(255,255,255,0.06); border: 1px solid rgba(255,255,255,0.14); backdrop-filter: blur(20px); text-align: center; max-width: 460px; }
    .badge { display: inline-block; padding: 6px 14px; border-radius: 999px; font-size: 12px; background: rgba(56,189,248,0.18); color: #7dd3fc; border: 1px solid rgba(56,189,248,0.35); margin-bottom: 16px; }
    h1 { margin: 0 0 10px; font-size: 28px; }
    p { margin: 0; color: #94a3b8; line-height: 1.6; }
  </style>
</head>
<body>
  <div class="card">
    <div class="badge">MHT CLOUD • LIVE PREVIEW</div>
    <h1>${project.name}</h1>
    <p>Upload your HTML, CSS, JS, images, or ZIP package from the MHT CLOUD File Manager and click Publish.</p>
  </div>
</body>
</html>`;
  fs.writeFileSync(path.join(dir, 'index.html'), starterHtml, 'utf8');
  const size = Buffer.byteLength(starterHtml, 'utf8');
  await prisma.project.update({ where: { id: project.id }, data: { storageBytes: BigInt(size) } });

  await logActivity({
    userId: req.user.id,
    projectId: project.id,
    action: 'WEBSITE_CREATED',
    category: 'WEB',
    message: `Created website "${project.name}" (${buildProjectUrl(project.subdomain)}).`,
  });

  return res.status(201).json({
    website: {
      ...project,
      storageBytes: size,
      url: buildProjectUrl(project.subdomain),
      previewUrl: `/api/websites/${project.id}/preview/`,
    },
  });
}));

// POST /api/websites/:id/publish
router.post('/:id/publish', requireAuth, asyncHandler(async (req, res) => {
  const project = await getOwnedSite(req.params.id, req.user);
  if (!project) return res.status(404).json({ error: 'Website project not found.' });

  const indexPath = path.join(getProjectDir(project.id), 'index.html');
  if (!fs.existsSync(indexPath)) {
    return res.status(400).json({ error: 'index.html is missing. Upload an index.html file before publishing.' });
  }

  const lastVersion = project.deployments[0]?.version || 0;
  const siteUrl = buildProjectUrl(project.subdomain);

  const [updated, deployment] = await prisma.$transaction([
    prisma.project.update({
      where: { id: project.id },
      data: { isPublished: true, status: 'PUBLISHED', lastDeployedAt: new Date() },
    }),
    prisma.deployment.create({
      data: {
        projectId: project.id,
        version: lastVersion + 1,
        status: 'SUCCESS',
        summary: `Published v${lastVersion + 1} to ${siteUrl}`,
        url: siteUrl,
        createdById: req.user.id,
      },
    }),
  ]);

  await logActivity({
    userId: req.user.id,
    projectId: project.id,
    action: 'WEBSITE_PUBLISHED',
    category: 'WEB',
    message: `Published website "${project.name}" (v${deployment.version}).`,
  });

  return res.json({
    ok: true,
    website: {
      ...updated,
      storageBytes: serializeBigInt(updated.storageBytes),
      url: siteUrl,
      previewUrl: `/api/websites/${project.id}/preview/`,
    },
    deployment,
    dnsNotice: `Custom domain ${siteUrl} requires wildcard DNS (*.${APP_DOMAIN}) and TLS routing to this server. Live preview is active immediately.`,
  });
}));

// POST /api/websites/:id/unpublish
router.post('/:id/unpublish', requireAuth, asyncHandler(async (req, res) => {
  const project = await getOwnedSite(req.params.id, req.user);
  if (!project) return res.status(404).json({ error: 'Website project not found.' });

  const updated = await prisma.project.update({
    where: { id: project.id },
    data: { isPublished: false, status: 'STOPPED', lastStoppedAt: new Date() },
  });

  await logActivity({
    userId: req.user.id,
    projectId: project.id,
    action: 'WEBSITE_UNPUBLISHED',
    category: 'WEB',
    message: `Unpublished website "${project.name}".`,
  });

  return res.json({
    ok: true,
    website: { ...updated, storageBytes: serializeBigInt(updated.storageBytes), url: buildProjectUrl(updated.subdomain) },
  });
}));

// GET /api/websites/:id/preview/* (Authenticated preview)
router.get('/:id/preview*', requireAuth, asyncHandler(async (req, res) => {
  const project = await getOwnedSite(req.params.id, req.user);
  if (!project) return res.status(404).send('Website not found');
  const subPath = req.params[0] || '/index.html';
  return sendStaticFileSafely(res, project.id, subPath);
}));

// Wildcard subdomain router (activated automatically when *.mht.com DNS points here)
async function subdomainRouter(req, res, next) {
  const rawHost = String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].split(':')[0].toLowerCase().trim();
  if (!rawHost || rawHost === APP_DOMAIN || rawHost === `www.${APP_DOMAIN}` || rawHost === 'localhost' || rawHost === '127.0.0.1') {
    return next();
  }
  const suffix = `.${APP_DOMAIN}`;
  if (!rawHost.endsWith(suffix)) {
    return next();
  }
  const sub = rawHost.slice(0, -suffix.length);
  if (!sub || sub.includes('.') || sub === 'api' || sub === 'admin') {
    return next();
  }

  try {
    const project = await prisma.project.findFirst({
      where: { subdomain: sub, type: 'WEBSITE', isPublished: true },
      select: { id: true, name: true },
    });
    if (!project) {
      return res.status(404).send(`MHT CLOUD: No published site found for ${APP_PROTOCOL}://${rawHost}`);
    }
    return sendStaticFileSafely(res, project.id, req.path);
  } catch (err) {
    return next(err);
  }
}

module.exports = { websiteRouter: router, subdomainRouter };
