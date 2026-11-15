# Veydris — Autonomous DevSecOps & Attack Surface Management

[![CI](https://github.com/sammy-cool/veydris/actions/workflows/ci.yml/badge.svg)](https://github.com/sammy-cool/veydris/actions/workflows/ci.yml)
[![Tests: 198/198 Passing](https://img.shields.io/badge/tests-198%2F198%20passing-brightgreen.svg)](https://github.com/sammy-cool/veydris)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Next.js 15](https://img.shields.io/badge/Next.js-15.5-black.svg)](https://nextjs.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.0-3178C6.svg)](https://www.typescriptlang.org/)
[![OpenAPI 3.1](https://img.shields.io/badge/OpenAPI-3.1.0-6BA539.svg)](/api/docs)
[![100% Free & Zero CC](https://img.shields.io/badge/100%25-Free%20%26%20Zero%20CC-orange.svg)](https://github.com/sammy-cool/veydris)

**Veydris** is a modern, unified DevSecOps intelligence, Attack Surface Management (ASM), and dynamic vulnerability orchestration platform. It operates 100% free with zero cloud dependencies, zero credit card requirements, and runs entirely on open-source technologies (Next.js 15 App Router, TypeScript, Tailwind CSS, Turso libSQL Cloud with SQLite WAL fallback, and Prisma 6).

---

## Key Capabilities

### 1. Dynamic Application Security Testing (DAST) & Spidering
- **Intelligent Web Crawler / Spider**: Recursively extracts `<a href>`, `<form action method>`, and `<script src>` links to uncover unlinked assets, dynamic routes, and hidden API endpoints.
- **Nuclei-Compatible Template Engine**: Parses and evaluates YAML-based security inspection templates to probe endpoints without modifying application core code.
- **OWASP Top 10 Probes**: Automated checks for missing security headers (HSTS, CSP, X-Frame-Options), CORS misconfigurations, SQL injection, open redirects, sensitive exposures (`.env`, `/.git/HEAD`, `/wp-config.php.bak`), and TLS cipher health.
- **Out-of-Band SSRF Canary Probing**: Generates unique OAST verification tokens (`SsrfOastCanaryPlugin`) to detect asynchronous or blind internal network request leakage with zero false positives.
- **CORS Misconfiguration & PoC Generator**: Audits arbitrary origin reflection and credential exposure (`CorsExploitPocPlugin`), synthesizing executable HTML exploit proof-of-concept reports.

### 2. Static Application Security Testing (SAST) & Code Quality
- **TypeScript Compiler AST Traversal**: Analyzes real Abstract Syntax Trees (`ts.createSourceFile`) for dangerous AST calls (`eval`, `Function()`, `innerHTML`, unsanitized SQL string concatenations).
- **Advanced CWE Top 25 Rules**: Traversal rules detecting Prototype Pollution (S6105 / CWE-1321), Path Traversal (S2083 / CWE-22), and Zip Slip archive extraction vulnerabilities (S6096 / CWE-29).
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
- **Automated GitHub Remediation PR Bot**: Automatically synthesizes unified `.patch` diffs and dispatches GitHub pull requests directly to target repositories (`/api/remediation/github-pr`).
- **Multi-Framework Executive Compliance Dossier**: Audits compliance across OWASP Top 10, SOC 2, ISO 27001, PCI-DSS v4.0, and HIPAA Security Rule (45 CFR §164.312), exportable as JSON, CSV, SARIF v2.1.0, or print-ready HTML (`GET /api/reports?format=html`).
- **Enterprise Architecture**: Complete C4 architectural models, component flowcharts, and UI wireframes available in [docs/ENTERPRISE_ARCHITECTURE.md](docs/ENTERPRISE_ARCHITECTURE.md).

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

**First-Run Super-Admin Setup:**
- Navigate to `/register` to create the initial Super-Admin account.
- The first registered user is automatically elevated to `ADMIN`.
- In production, subsequent public signups are strictly locked (`403 Forbidden`).

---

## 100% Free Live Deployment (Render & Turso — Zero CC)

Veydris comes pre-configured with a Render Blueprint [`render.yaml`](render.yaml) for instant, 100% free deployment with zero credit card required:

1. Fork or push this repository to your GitHub account.
2. Create a free database on [Turso.tech](https://turso.tech) (libSQL Cloud, 100% free forever, 9GB storage, zero CC).
3. Sign in to [Render.com](https://render.com) using your GitHub account (No credit card needed).
4. Click **New +** -> **Web Service** -> select your `veydris` repository.
5. In Render Environment Variables, add:
   - `TURSO_DATABASE_URL` = `libsql://your-db.turso.io`
   - `TURSO_AUTH_TOKEN` = `your-turso-auth-token`
6. Click **Create Web Service**. Render builds and deploys Veydris automatically!

---

## 24/7 Self-Sovereign Live Uptime (Zero 3rd-Party Websites)

Render free tier services sleep after 15 minutes of inactivity. Veydris includes built-in, 100% private mechanisms to stay awake 24/7 without exposing your endpoints to any external monitoring service:

### Tier 1: Built-in In-Process Autonomous Heartbeat (Automatic)
The Node.js server lifecycle daemon ([src/lib/services/autonomousHeartbeat.ts](src/lib/services/autonomousHeartbeat.ts)) automatically pings its own public URL (`RENDER_EXTERNAL_URL/api/health`) every 8 minutes, resetting Render's 15-minute inactivity timer directly from within the container.

### Tier 2: Local Workstation CLI Heartbeat
Run directly from your own terminal:
```bash
# Single execution (ideal for user crontab: */10 * * * *)
bash scripts/keepalive-local.sh

# Continuous local background daemon
npm run keepalive:local:daemon
```

### Tier 3: GitHub Actions Heartbeat Workflow
The included workflow [`.github/workflows/keepalive.yml`](.github/workflows/keepalive.yml) runs inside your private GitHub repository on a schedule to ensure continuous health.

---

## Verification & Quality Gates

Run the project's verification pipeline:

```bash
# 1. Automated Vitest Suite (32 test suites, 198 passing tests)
npx vitest run

# 2. Strict TypeScript Compiler Check (0 errors)
npx tsc --noEmit

# 3. Code Linting & SonarJS Clean Code (0 warnings, 0 errors)
npm run lint

# 4. Production Build Gate (All 50 routes compiled)
npm run build
```

---

## Architecture Overview

```
src/
├── app/                  # Next.js 15 App Router (Pages, UI, REST APIs)
│   ├── api/              # Endpoints: auth, scans, reports, events, remediation, PR check
│   ├── dashboard/        # ASM targets, vulnerabilities, code-analysis, stress-testing
│   └── globals.css       # Fluid responsive styling with Tailwind CSS
├── lib/
│   ├── audit/            # Persistent immutable audit logging engine
│   ├── auth/             # HMAC-SHA256 session token generator & RBAC enforcer
│   ├── db/               # Prisma SQLite client with automated WAL pragma configuration
│   ├── domain/           # FIRST.org CVSS v3.1 calculator & core entities
│   ├── events/           # Real-time Server-Sent Events (SSE) system event bus
│   ├── remediation/      # Automated GitHub PR Bot & git diff synthesis
│   ├── reports/          # Multi-framework compliance dossiers (OWASP, SOC2, ISO, PCI, HIPAA)
│   ├── scanner/          # DAST crawler, Nuclei YAML, OWASP, TLS, SSRF OAST, CORS PoC
│   ├── scheduler/        # Continuous scheduled scan daemon & log retention pruner
│   ├── security/         # SQLite persistent sliding-window rate limiter
│   ├── sonar/            # AST-based SAST code analyzer (TypeScript Compiler API)
│   └── stress/           # Worker-thread concurrent traffic & latency analyzer
└── tests/                # 25 Vitest test suites (153 passing tests)
```

See [docs/ENTERPRISE_ARCHITECTURE.md](docs/ENTERPRISE_ARCHITECTURE.md) for full C4 architecture diagrams, UI wireframes, and threat modeling.

---

## License

MIT © [sammy-cool](https://github.com/sammy-cool)
