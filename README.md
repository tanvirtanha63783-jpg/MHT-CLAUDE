# MHT CLOUD — Telegram Bot & Website Hosting Platform

A flat-structure, production-oriented SaaS hosting platform built with **Node.js, Express, PostgreSQL, Prisma ORM**, and an **Apple iOS 18/26-inspired Glassmorphism** interface.

## Project Structure (Strict Flat Root)

All source files live directly inside the single root directory — zero nested source folders:

- `server.js` — Main Express server, security headers, health endpoint, subdomain routing, graceful shutdown
- `account.js` — Auth & account management (register, login, logout, persistent sessions, password reset, profile)
- `database.js` — Prisma PostgreSQL client, AES-256-GCM secret encryption, external storage helpers, seeding
- `middleware.js` — Session auth, admin authorization, rate limiting, CSRF origin guard, validation, error handler
- `hosting.js` — Dashboard analytics, project CRUD, secure file manager (upload/download/edit/rename/ZIP extract), env vars
- `telegram.js` — Telegram bot hosting, encrypted token storage, isolated child process manager, redacted SSE logs
- `website.js` — Static website hosting, publish/unpublish, deployments, safe preview & wildcard subdomain router
- `admin.js` — Role-protected admin panel (users, projects, logs, system resources, platform settings)
- `index.html` — Responsive single-file iOS Glass UI SPA (desktop sidebar + mobile bottom tab bar)
- `schema.prisma` — Complete PostgreSQL Prisma schema
- `package.json` — Dependencies and npm scripts
- `.env.example` — Required environment variables template
- `render.yaml` — Render deployment blueprint

## Local Setup

1. Install dependencies:
   ```bash
   npm install
   ```
2. Copy `.env.example` to `.env` and configure `DATABASE_URL`, `SESSION_SECRET`, and `ENCRYPTION_KEY`.
3. Generate Prisma client and push schema to PostgreSQL:
   ```bash
   npm run prisma:generate
   npm run prisma:push
   ```
4. Start the server:
   ```bash
   npm start
   ```
5. Verify health endpoint:
   ```bash
   curl http://localhost:3000/api/health
   ```

## Render Deployment & Infrastructure Notes

- **Web Service**: Deploy using `render.yaml` (`npm install` -> `prisma generate` -> `prisma db push` -> `npm start`).
- **Health Check**: Configured at `/api/health`.
- **Persistent Storage**: Render's ephemeral filesystem resets on deploy/restart. Attach a paid **Render Persistent Disk** mounted at `/var/data/mht-cloud` (set `STORAGE_ROOT=/var/data/mht-cloud`) or connect S3-compatible object storage for durable user files.
- **Background Workers**: Free web services spin down after inactivity. For always-on Telegram bots, use a paid always-on web plan or a dedicated **Render Background Worker** and set `BOT_WORKER_MODE=external` on the web service.
- **Wildcard Domain (`https://username.mht.com`)**: Custom domains require real DNS records (`A` / `CNAME` for `*.mht.com` pointing to your server/proxy) and wildcard TLS certificates. Until DNS is configured, hosted websites are immediately accessible via the built-in preview route `/api/websites/:id/preview/`.

## Security Highlights

- Passwords hashed with `bcryptjs` (cost factor 12); plain-text passwords are never stored.
- Sessions stored as SHA-256 hashes in PostgreSQL with `HttpOnly`, `SameSite=Lax`, and `Secure` (production) cookies.
- Telegram Bot Tokens and project environment variables are encrypted at rest with **AES-256-GCM** and masked/redacted in all API responses and logs.
- Uploaded bot code never executes inside the Express process — it runs in an isolated child process with restricted environment variables and `--max-old-space-size` memory limits.
- Strict path-traversal and ZIP-Slip / zip-bomb protection across all file operations.
