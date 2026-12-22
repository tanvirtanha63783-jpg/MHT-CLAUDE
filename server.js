'use strict';

require('dotenv').config();

const path = require('path');
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const cookieParser = require('cookie-parser');

const {
  prisma,
  initDatabase,
  APP_DOMAIN,
  APP_PROTOCOL,
  BOT_WORKER_MODE,
} = require('./database');
const { apiLimiter, csrfOriginCheck, errorHandler } = require('./middleware');
const { accountRouter } = require('./account');
const { hostingRouter } = require('./hosting');
const { telegramRouter, stopAllBots } = require('./telegram');
const { websiteRouter, subdomainRouter } = require('./website');
const { adminRouter } = require('./admin');

const app = express();
const PORT = Number(process.env.PORT || 3000);

if (process.env.TRUST_PROXY === '1' || process.env.NODE_ENV === 'production') {
  app.set('trust proxy', 1);
}

// Security headers (configured to allow our single-file glassmorphism UI & inline preview iframes)
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'"],
      styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
      fontSrc: ["'self'", 'https://fonts.gstatic.com', 'data:'],
      imgSrc: ["'self'", 'data:', 'blob:', 'https:'],
      connectSrc: ["'self'"],
      frameSrc: ["'self'", 'blob:'],
    },
  },
  crossOriginEmbedderPolicy: false,
}));

const configuredOrigin = (process.env.CORS_ORIGIN || '').trim();
app.use(cors({
  origin: (origin, callback) => {
    if (!origin) return callback(null, true);
    if (configuredOrigin && origin === configuredOrigin) return callback(null, true);
    try {
      const host = new URL(origin).hostname;
      if (
        host === APP_DOMAIN ||
        host.endsWith(`.${APP_DOMAIN}`) ||
        host === 'localhost' ||
        host === '127.0.0.1'
      ) {
        return callback(null, true);
      }
    } catch (_) {}
    return callback(null, false);
  },
  credentials: true,
}));

app.use(cookieParser());
app.use(express.json({ limit: '2mb' }));
app.use(express.urlencoded({ extended: true, limit: '2mb' }));

// Wildcard subdomain website serving (*.mht.com)
app.use(subdomainRouter);

// Health check endpoint for Render
app.get('/api/health', async (req, res) => {
  let dbStatus = 'disconnected';
  try {
    await prisma.$queryRaw`SELECT 1`;
    dbStatus = 'connected';
  } catch (err) {
    dbStatus = 'error';
  }

  const healthy = dbStatus === 'connected';
  return res.status(healthy ? 200 : 503).json({
    status: healthy ? 'ok' : 'degraded',
    service: 'MHT CLOUD',
    database: dbStatus,
    domain: `${APP_PROTOCOL}://*.${APP_DOMAIN}`,
    workerMode: BOT_WORKER_MODE,
    uptimeSec: Math.floor(process.uptime()),
    memoryMb: Math.round(process.memoryUsage().rss / 1024 / 1024),
    timestamp: new Date().toISOString(),
  });
});

// Rate limiting & CSRF origin protection on API
app.use('/api', apiLimiter);
app.use('/api', csrfOriginCheck);

// Public platform branding config
app.get('/api/config', (req, res) => {
  res.json({
    brand: 'MHT CLOUD',
    domain: APP_DOMAIN,
    protocol: APP_PROTOCOL,
    exampleUrl: `${APP_PROTOCOL}://username.${APP_DOMAIN}`,
    workerMode: BOT_WORKER_MODE,
  });
});

// API Routers
app.use('/api', accountRouter);
app.use('/api', hostingRouter);
app.use('/api/bots', telegramRouter);
app.use('/api/websites', websiteRouter);
app.use('/api/admin', adminRouter);

// Serve the single-file iOS Glassmorphism dashboard
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.get('*', (req, res, next) => {
  if (req.path.startsWith('/api/')) {
    return res.status(404).json({ error: 'API endpoint not found.' });
  }
  return res.sendFile(path.join(__dirname, 'index.html'));
});

app.use(errorHandler);

async function bootstrap() {
  try {
    await initDatabase();
    console.log('[MHT CLOUD] Database connected and initialized.');
  } catch (err) {
    console.error('[MHT CLOUD] Database initialization warning:', err.message);
    console.error('[MHT CLOUD] Ensure DATABASE_URL points to a running PostgreSQL instance and run npm run prisma:push.');
  }

  const server = app.listen(PORT, '0.0.0.0', () => {
    console.log(`[MHT CLOUD] Server running on port ${PORT} (${APP_PROTOCOL}://${APP_DOMAIN})`);
  });

  const shutdown = async (signal) => {
    console.log(`[MHT CLOUD] Received ${signal}. Stopping managed bots and closing server...`);
    await stopAllBots();
    server.close(async () => {
      await prisma.$disconnect().catch(() => {});
      process.exit(0);
    });
    setTimeout(() => process.exit(1), 5000);
  };

  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
}

if (require.main === module) {
  bootstrap();
}

module.exports = app;
