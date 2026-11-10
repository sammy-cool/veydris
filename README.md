# Veydris — Autonomous DevSecOps & Attack Surface Management

[![CI](https://github.com/sammy-cool/veydris/actions/workflows/ci.yml/badge.svg)](https://github.com/sammy-cool/veydris/actions/workflows/ci.yml)
[![Tests: 76/76 Passing](https://img.shields.io/badge/tests-76%2F76%20passing-brightgreen.svg)](https://github.com/sammy-cool/veydris)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Next.js 15](https://img.shields.io/badge/Next.js-15.5-black.svg)](https://nextjs.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.0-3178C6.svg)](https://www.typescriptlang.org/)
[![100% Free & Zero CC](https://img.shields.io/badge/100%25-Free%20%26%20Zero%20CC-orange.svg)](https://github.com/sammy-cool/veydris)

**Veydris** is a modern, unified DevSecOps intelligence, Attack Surface Management (ASM), and dynamic vulnerability orchestration platform. It operates 100% free with zero cloud dependencies, zero credit card requirements, and runs entirely on open-source technologies (Next.js 15 App Router, TypeScript, Tailwind CSS, Prisma SQLite with WAL mode).

---

## Key Capabilities

### 1. Dynamic Application Security Testing (DAST) & Spidering
- **Intelligent Web Crawler / Spider**: Recursively extracts `<a href>`, `<form action method>`, and `<script src>` links to uncover unlinked assets, dynamic routes, and hidden API endpoints.
- **Nuclei-Compatible Template Engine**: Parses and evaluates YAML-based security inspection templates to probe endpoints without modifying application core code.
- **OWASP Top 10 Probes**: Automated checks for missing security headers (HSTS, CSP, X-Frame-Options), CORS misconfigurations, SQL injection, open redirects, sensitive exposures (`.env`, `/.git/HEAD`, `/wp-config.php.bak`), and TLS cipher health.

### 2. Static Application Security Testing (SAST) & Code Quality
- **TypeScript Compiler AST Traversal**: Eliminates false positives from regex scanning by analyzing real Abstract Syntax Trees (`ts.createSourceFile`) for dangerous AST calls (`eval`, `Function()`, `innerHTML`, and unsanitized SQL string concatenations).
- **Interactive Code Editor with Gutter Markers**: Visual dot indicators on code lines with hover tooltips and an issue jumper bar for rapid triage.
- **GitHub Pull Request SAST Review Webhook**: Automatically inspects modified pull request files and outputs formatted Markdown security review tables with severity breakdowns.

### 3. Risk Calculation & Traffic Simulation
- **FIRST.org CVSS v3.1 Engine**: Computes exact CVSS vector scores (Impact Sub-Score, Exploitability Sub-Score, Scope Change evaluation, and official ceiling rounding).
- **Multi-Threaded Stress Engine**: High-concurrency traffic simulation powered by `node:worker_threads` and cooperative event-loop micro-batching for accurate P50, P90, P95, and P99 latency percentiles.

### 4. Hardened Security, Governance & Scalability
- **Cryptographic HMAC-SHA256 Session Auth**: Tamper-proof session tokens with secret signing, expiry validation, and route-level Role-Based Access Control (`ADMIN` vs `VIEWER`).
- **RFC 6238 TOTP Two-Factor Authentication**: Authenticator app compatible (Google Authenticator, Bitwarden) with QR code URI generation and clock-drift tolerance.
- **Persistent Rate Limiting**: SQLite-backed sliding window rate limiter that persists across restarts and multi-process workers.
- **SQLite High Concurrency**: Configured with Write-Ahead Logging (`PRAGMA journal_mode = WAL`), `busy_timeout = 5000ms`, and `synchronous = NORMAL`.
- **Server-Sent Events (SSE)**: Real-time broadcast channel (`/api/events`) for instant client-side scan logs and system alerts.
- **Automated Remediation Hotfix Generator**: Creates unified `.patch` diffs and hotfix branch metadata for discovered vulnerabilities with one click.
- **Printable Executive Compliance Dossier**: Standalone, print-ready HTML export format for external security auditors (`GET /api/reports?format=html`).

---

## Quickstart (Local Development)

### Prerequisites
- Node.js >= 20.x
- npm >= 10.x

### 1. Clone & Install
```bash
git clone https://github.com/sammy-cool/veydris.git
cd veydris
npm install
```

### 2. Initialize Database & Demo Seed Data
```bash
npx prisma generate
npx prisma db push
node scripts/seed.mjs
```

### 3. Launch Development Server
```bash
npm run dev
```
Open [http://localhost:3000](http://localhost:3000) in your browser.

**Default Admin Credentials:**
- **Email:** `admin@veydris.local`
- **Role:** Administrator (Full RBAC permissions)

---

## 100% Free Live Deployment (Render — Zero CC)

Veydris comes pre-configured with a Render Blueprint [`render.yaml`](render.yaml) for instant, 100% free deployment with zero credit card required:

1. Fork or push this repository to your GitHub account.
2. Sign in to [Render.com](https://render.com) using your GitHub account (No credit card needed).
3. Click **New +** -> **Web Service** -> select your `veydris` repository.
4. Render automatically detects the configuration from `render.yaml`:
   - **Environment:** Node
   - **Build Command:** `npm install --include=dev && npm run build`
   - **Start Command:** `npm start`
   - **Health Check Path:** `/api/health`
5. Click **Create Web Service**. Render will build and deploy Veydris to a free `https://<service-name>.onrender.com` URL!

---

## 24/7 Live Uptime (Sleep-Prevention)

Render free tier services go to sleep after 15 minutes of inactivity. To keep your Veydris deployment running 24/7 with zero cold starts, choose either of these 100% free options:

### Option A: Built-in GitHub Actions Workflow (Recommended)
1. Go to your GitHub repository: **Settings** -> **Secrets and variables** -> **Actions** -> **Variables**.
2. Add a new repository variable:
   - **Name:** `RENDER_APP_URL`
   - **Value:** `https://your-service-name.onrender.com` (your live Render URL)
3. The included workflow [`.github/workflows/keepalive.yml`](.github/workflows/keepalive.yml) will automatically ping `/api/health` every 14 minutes, keeping your service active 24/7!

### Option B: Free External Cron (cron-job.org)
1. Go to [cron-job.org](https://cron-job.org) (100% free, no credit card).
2. Create a cron job:
   - **URL:** `https://your-service-name.onrender.com/api/health`
   - **Schedule:** Every 10 minutes (`*/10 * * * *`)

---

## Verification & Quality Gates

Run the project's Four-Pillars verification pipeline at any time:

```bash
# 1. Automated Vitest Suite (76 unit/integration tests)
npx vitest run

# 2. Strict TypeScript Compiler Check (0 errors)
npx tsc --noEmit

# 3. Code Linting (ESLint)
npm run lint

# 4. Production Build Gate
npm run build
```

---

## Architecture Overview

```
src/
├── app/                  # Next.js 15 App Router (Pages, UI, REST APIs)
│   ├── api/              # Endpoints: auth, scans, reports, events, hotfix, PR check
│   ├── dashboard/        # ASM targets, vulnerabilities, code-analysis, stress-testing
│   └── globals.css       # Fluid responsive styling with Tailwind CSS
├── lib/
│   ├── audit/            # Persistent immutable audit logging engine
│   ├── auth/             # HMAC-SHA256 session token generator & RBAC enforcer
│   ├── db/               # Prisma SQLite client with automated WAL pragma configuration
│   ├── domain/           # FIRST.org CVSS v3.1 calculator & core entities
│   ├── events/           # Real-time Server-Sent Events (SSE) system event bus
│   ├── reports/          # PDF, JSON, and standalone printable HTML dossier exporters
│   ├── scanner/          # DAST crawler, Nuclei YAML engine, OWASP & TLS probes
│   ├── scheduler/        # Continuous scheduled scan daemon & log retention pruner
│   ├── security/         # SQLite persistent sliding-window rate limiter
│   ├── sonar/            # AST-based SAST code analyzer (TypeScript Compiler API)
│   └── stress/           # Worker-thread concurrent traffic & latency analyzer
└── tests/                # 16 Vitest test suites (76 passing tests)
```

---

## License

MIT © [sammy-cool](https://github.com/sammy-cool)
