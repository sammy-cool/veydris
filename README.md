# Veydris — Autonomous DevSecOps & Attack Surface Security Platform

[![CI](https://github.com/sammy-cool/veydris/actions/workflows/ci.yml/badge.svg)](https://github.com/sammy-cool/veydris/actions/workflows/ci.yml)
[![Tests: 335/335 Passing](https://img.shields.io/badge/tests-335%2F335%20passing-brightgreen.svg)](https://github.com/sammy-cool/veydris)
[![E2E: 16/16 Playwright](https://img.shields.io/badge/E2E-16%2F16%20Playwright-brightgreen.svg)](https://github.com/sammy-cool/veydris)
[![Security Posture](https://veydris.onrender.com/api/badge)](https://veydris.onrender.com/api/badge)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Next.js 15](https://img.shields.io/badge/Next.js-15.5-black.svg)](https://nextjs.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.0-3178C6.svg)](https://www.typescriptlang.org/)
[![OpenAPI 3.1](https://img.shields.io/badge/OpenAPI-3.1.0-6BA539.svg)](https://veydris.onrender.com/api/docs)
[![100% Free & Zero CC](https://img.shields.io/badge/100%25-Free%20%26%20Zero%20CC-orange.svg)](https://github.com/sammy-cool/veydris)

**Veydris** is a modern, unified DevSecOps intelligence, Attack Surface Management (ASM), and dynamic vulnerability orchestration platform. It operates 100% free with zero cloud dependencies, zero credit card requirements, and runs entirely on open-source technologies (Next.js 15 App Router, TypeScript, Tailwind CSS, Turso libSQL Cloud with SQLite WAL fallback, and Prisma 6).

---

## Visual Showcase

| DEFCON SOC Command Center | Cyber Attack & Threat Scorecard (BAS) |
| :---: | :---: |
| ![DEFCON SOC Command Center](docs/screenshots/dashboard-overview.png) | ![BAS Cyber Threat Scorecard](docs/screenshots/bas-scorecard.png) |

| Virtual Patching Studio (Nginx / ModSecurity / Cloudflare) | SBOM & Supply Chain (CycloneDX v1.5 + OWASP A06) |
| :---: | :---: |
| ![Virtual Patching WAF Studio](docs/screenshots/virtual-patch-waf.png) | ![SBOM & Supply Chain Dashboard](docs/screenshots/supply-chain-sbom.png) |

---

## Key Capabilities

### 1. Dynamic Application Security Testing (DAST) & Spidering
- **Intelligent Web Crawler / Spider**: Recursively extracts `<a href>`, `<form action method>`, and `<script src>` links to uncover unlinked assets, dynamic routes, and hidden API endpoints.
- **Nuclei-Compatible Template Engine**: Parses and evaluates YAML-based security inspection templates to probe endpoints without modifying application core code.
- **OWASP Top 10 Probes**: Automated checks for missing security headers (HSTS, CSP, X-Frame-Options), CORS misconfigurations, SQL injection, open redirects, sensitive exposures (`.env`, `/.git/HEAD`, `/wp-config.php.bak`), and TLS cipher health.
- **Out-of-Band SSRF Canary Probing**: Generates unique OAST verification tokens (`SsrfOastCanaryPlugin`) for callback-verified detection of asynchronous or blind internal network request leakage with minimal false positives.
- **CORS Misconfiguration & PoC Generator**: Audits arbitrary origin reflection and credential exposure (`CorsExploitPocPlugin`), synthesizing executable HTML exploit proof-of-concept reports.

### 2. Static Application Security Testing (SAST) & Code Quality
- **TypeScript Compiler AST Traversal**: Analyzes real Abstract Syntax Trees (`ts.createSourceFile`) for dangerous AST calls (`eval`, `Function()`, `innerHTML`, unsanitized SQL string concatenations).
- **Advanced CWE Top 25 Rules**: Traversal rules detecting Prototype Pollution (S6105 / CWE-1321), Path Traversal (S2083 / CWE-22), and Zip Slip archive extraction vulnerabilities (S6096 / CWE-29).
- **Hardcoded Secret & Credential Leak Scanner**: Detects AWS IAM keys, GitHub PATs, private PEM blocks, Stripe live keys, DB credential URIs, and high-entropy secrets (CWE-798) with automatic redaction across SAST and PR reviews.
- **CIS Docker Benchmark & Container Analyzer**: Audits `Dockerfile` / `Containerfile` configs for privileged `USER root`, `:latest` base tags, `ENV` secrets, remote `ADD`, `curl | bash`, and missing `HEALTHCHECK`.
- **Interactive Code Editor with Gutter Markers**: Visual dot indicators on code lines with hover tooltips and an issue jumper bar for rapid triage.
- **GitHub Pull Request SAST Review Webhook**: Automatically inspects modified pull request files and outputs formatted Markdown security review tables with severity breakdowns.

### 3. Interactive Remediation Studio, Virtual Patching & 1-Click Auto-Fix
- **Side-by-Side Git Diff Viewer**: Interactive split-screen visual code diff with Red/Green syntax highlighting comparing vulnerable lines against verified patches.
- **Virtual Patching (WAF Rule Export)**: Generates ready-to-deploy **Nginx**, **ModSecurity (OWASP CRS)**, and **Cloudflare WAF** rules from detected findings (`/api/remediation/waf`).
- **1-Click GitHub Pull Request Bot**: Directly synthesizes unified `.patch` diffs and dispatches secure pull requests (`veydris/security-fix-...`) to linked GitHub repositories.
- **Automated Patch Sandbox Verification**: Validates AST safety and ensures the generated patch completely remediates the flaw before PR dispatch.

### 3b. Polyglot SBOM & Supply Chain Security (OWASP A06)
- **CycloneDX v1.5 SBOM Generator**: Extracts dependencies across **Node.js (`package.json`/`package-lock.json` → `pkg:npm/...`)**, **Python (`requirements.txt` → `pkg:pypi/...`)**, and **Go (`go.mod` → `pkg:golang/...`)** and exports valid `.cdx.json` SBOMs.
- **CVE, CISA KEV & Advisory Auditing**: Audits dependencies against the offline CVE matrix + optional live **OSV.dev** batch lookup (`/api/supply-chain`), flags **CISA Known Exploited Vulnerabilities (KEV)**, and supports 1-click backlog promotion.

### 4. Visual Attack Surface & Exploit Topology Graph
- **Interactive Blast Radius Topology**: Visualizes the complete 4-tier threat graph (`Subdomain` → `Exposed Port` → `Detected CVE / CWE` → `Data Asset Impact`).
- **Critical Pivot Point Highlighting**: Visual indicators pinpointing lateral movement pathways, unshielded ingress nodes, and high-risk network blast radiuses.

### 5. Multi-Framework Compliance Matrix Dashboard
- **Real-Time Readiness Meters**: Live compliance percentages across SOC 2 Type II, ISO/IEC 27001:2022, PCI-DSS v4.0, and HIPAA Security Rule (45 CFR §164.312).
- **Control Gap Isolation**: Pinpoints exact failing regulatory controls (`CC6.6`, `CC6.8`, `A.8.8`, `Req 6.2.4`, `§164.312(a)(1)`) directly mapped to active vulnerabilities.
- **Exportable Audit Dossiers**: Exportable in SARIF v2.1.0, JSON, CSV, print-ready HTML (`/api/reports?format=html`), and Executive Markdown.

### 6. Cyber Attack & Threat Simulation Engine (BAS & Chaos)
- **Breach & Attack Simulation (BAS)**: Emulates real-world adversarial attacks against targets to validate edge defenses, WAF rules, and rate limiters before adversaries exploit them.
- **Multi-Vector SQL Injection Storm**: Injects Union-based (`' UNION SELECT null, @@version--`), Boolean-blind (`' OR 1=1--`), and Time-based sleep payloads (`' OR SLEEP(5)--`) mapped to CWE-89 and MITRE ATT&CK T1190.
- **XSS & Polyglot Storm**: Deploys Stored/Reflected/DOM XSS vectors, SVG onload handlers, and context-escaping polyglots (`javascript:/*-->...</svg/onload=1>`) mapped to CWE-79 and MITRE ATT&CK T1190.
- **Brute Force & Credential Stuffing**: Simulates high-frequency authentication abuse with rotating scanner User-Agents (`Hydra`, `sqlmap`, `requests`) mapped to CWE-307 and MITRE ATT&CK T1110.
- **Port Scan & Service Discovery Sweeps**: Probes standard and administrative network ports (80, 443, 8080, 8443, 3000, 5432, 6379, 27017) mapped to MITRE ATT&CK T1046.
- **Cyber Threat Posture Scorecard**: Real-time evaluation of Threat Deflection Ratio (%), Deflected vs Bypassed payload counts, Security Posture Grade (`SECURE_HARDENED`, `ADEQUATE`, `PERIMETER_AT_RISK`, `HIGHLY_VULNERABLE`), and MITRE ATT&CK Enterprise Matrix coverage.
- **Layer 7 DDoS Attack Vectors**: Evaluates perimeter resilience using `CACHE_BUST_ORIGIN` (bypasses CDN cache via high-entropy query/headers), `SLOWLORIS_CONNECTION_DRAIN` (TCP socket exhaustion), and `HTTP2_RAPID_RESET_EMULATION` (CVE-2023-44487 stream reset storms).
- **Google SRE Error Budget Burn Rate**: Evaluates real-time consumption velocity against 99.0%, 99.9%, and 99.99% SLAs, warning on 14.4x critical tiers with time-to-budget-exhaustion forecasting.
- **Canary A/B Regression Benchmarking**: Mark any run as Baseline Run A and benchmark subsequent Canary code versions with side-by-side RPS, P95, and error-rate delta analytics.
- **Multi-Region Geo-Latency Pulse & Telemetry**: Injects calibrated RTT offsets for US East, EU West, and AP South, streaming high-frequency NDJSON/CSV exportable telemetry.

### 7. Hardened Security, Governance & Production Infrastructure
- **Cryptographic HMAC-SHA256 Session Auth**: Tamper-proof session tokens with secret signing, expiry validation, and route-level Role-Based Access Control (`ADMIN`, `OPERATOR`, `AUDITOR`).
- **RFC 6238 TOTP Two-Factor Authentication**: Authenticator app compatible (Google Authenticator, Bitwarden) with QR code URI generation and clock-drift tolerance.
- **Persistent Rate Limiting**: SQLite-backed sliding window rate limiter that persists across restarts and multi-process workers.
- **SQLite High Concurrency**: Configured with Write-Ahead Logging (`PRAGMA journal_mode = WAL`), `busy_timeout = 5000ms`, and `synchronous = NORMAL`.
- **Production Nginx & Docker Compose Stack**: Production reverse proxy configuration (`deploy/nginx/nginx.conf`) with modern TLS ciphers, rate-limiting zones, and multi-service orchestration (`deploy/docker-compose.yml`).
- **Server-Sent Events (SSE)**: Real-time broadcast channel (`/api/events`) for instant client-side scan logs and system alerts.
- **Live SVG Security Posture Badge (`GET /api/badge`)**: Public Shields.io-style SVG badge reflecting real fleet or target posture grade and DEFCON tier for GitHub `README.md` embedding.
- **Global Command Palette (`Ctrl+K` / `Cmd+K`)**: Instant keyboard-accessible quick switcher across all 11 SecOps modules, triage filters, and API endpoints.
- **Enterprise Architecture**: Complete C4 architectural models, component flowcharts, and UI wireframes available in [docs/ENTERPRISE_ARCHITECTURE.md](docs/ENTERPRISE_ARCHITECTURE.md).

---

## Quickstart (1-Command Docker Container)

```bash
docker run -d -p 3000:3000 --name veydris ghcr.io/sammy-cool/veydris:latest
```
Open [http://localhost:3000](http://localhost:3000) in your browser.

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

**Workspace Onboarding & Access Modes:**
- **Public Multi-Tenant SaaS (`ALLOW_PUBLIC_REGISTRATION="true"`)**: Every visitor who signs up at `/register` automatically receives their own isolated **Workspace** as Workspace Owner (`ADMIN`) and can invite teammates with `ADMIN`, `OPERATOR`, or `AUDITOR` roles.
- **Private Invite-Only Perimeter (`ALLOW_PUBLIC_REGISTRATION="false"`)**: The first registered account becomes `ADMIN`, and all subsequent public signups return `403 Forbidden`; new teammates join only via time-limited single-use invite links generated by the Workspace Admin in Settings.

---

## 100% Free Live Deployment (Render & Turso — Zero CC)

Veydris comes pre-configured with a Render Blueprint [`render.yaml`](render.yaml) for instant, 100% free deployment with zero credit card required:

1. Fork or push this repository to your GitHub account.
2. Create a free database on [Turso.tech](https://turso.tech) (libSQL Cloud, 100% free forever, 9GB storage, zero CC).
3. Sign in to [Render.com](https://render.com) using your GitHub account (No credit card needed).
4. Click **New +** -> **Web Service** -> select your `veydris` repository.
5. In Render Environment Variables, add:
   - `SESSION_SECRET` = 64-char hex (`openssl rand -hex 32`) — **Required** (cookie signing across Edge & Node)
   - `ENCRYPTION_KEY` = 64-char hex (`openssl rand -hex 32`) — **Recommended** (AES-256-GCM at-rest secrets)
   - `TURSO_DATABASE_URL` = `libsql://your-db.turso.io` — **Required** for persistent Turso cloud storage
   - `TURSO_AUTH_TOKEN` = `your-turso-auth-token` — **Required** with `TURSO_DATABASE_URL`
   - `ALLOW_PUBLIC_REGISTRATION` = `"true"` (Public Multi-Tenant SaaS) or `"false"` (Invite-Only Enterprise)
   *(Render automatically injects `RENDER=true` and `RENDER_EXTERNAL_URL`, and Sentinel telemetry defaults are built in—see [`.env.example`](.env.example) for the complete reference of every variable.)*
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
# 1. Automated Vitest suite
npx vitest run

# 2. Strict TypeScript compiler check
npx tsc --noEmit

# 3. Code linting & SonarJS checks
npm run lint

# 4. Production build check (does not run database synchronization)
npm run build

# 5. Playwright E2E, mobile responsiveness & accessibility checks
npm run test:e2e
```

### Coverage and SonarQube

- `npm run test:coverage` reports Vitest coverage for application source under `src/`, including pages, components and untested files. Playwright browser coverage and executable scripts outside `src/` are not measured by this report.
- `npm run test:coverage:release` requires 100% lines, statements, branches and functions in that scope. The tagged GitHub Release workflow blocks publication if this check fails. Ordinary CI reports coverage without claiming the target has been reached.
- To enable SonarQube Server analysis on main-branch pushes, create project `veydris-core` on a reachable server, set repository variable `SONAR_HOST_URL` and repository secret `SONAR_TOKEN`. Configure the server quality profile and quality gate. Analysis waits for the gate result; without the URL it is skipped. SonarJS lint is not a substitute for server analysis.

Database synchronization is an explicit operation (`npm run db:sync`). For local development, initialize the database with `npm run setup` before running the verification pipeline. Render runs synchronization after a successful build; check that the service uses the updated Blueprint build command. Cloud synchronization requires `NODE_ENV=production` and does not allow demo fixtures. Back up production data before schema changes.

### Drop-In GitHub Code Scanning (SARIF v2.1.0)
Veydris includes a ready-to-use workflow at [`.github/workflows/veydris-scan.yml`](.github/workflows/veydris-scan.yml) that runs AST SAST, Hardcoded Secret Detection (`CWE-798`), and Supply Chain SBOM CVE auditing on every Pull Request and uploads **SARIF v2.1.0** directly to GitHub's **Security → Code Scanning Alerts** tab:

```bash
node bin/veydris.mjs sast --dir src --format sarif --output veydris.sarif --fail-on BLOCKER
```

---

## Architecture Overview

```
src/
├── app/                  # Next.js 15 App Router (Pages, UI, REST APIs)
│   ├── api/              # Endpoints: auth, scans, reports, events, remediation/waf, supply-chain, compliance, stress
│   ├── dashboard/        # ASM targets, vulnerabilities, code-analysis, supply-chain, compliance, stress-testing
│   └── globals.css       # Fluid responsive styling with Tailwind CSS
├── components/           # Reusable UI & specialized DevSecOps modules
│   ├── attack-surface/   # Attack Path Topology Graph & Blast Radius visualizer
│   ├── dashboard/        # Modular SOC DEFCON banner, posture scorecards & telemetry tables
│   ├── remediation/      # Remediation Studio modal, Git diff viewer & WAF virtual patcher
│   ├── stress/           # Error Budget Burn, Autoscaling Cooldown, Canary A/B, Telemetry
│   └── ui/               # Accessible design system primitives (Cards, Badges, Drawers, Modals)
├── config/               # Environment-dependent runtime config (BRAND, Telemetry SDK)
├── constants/            # Immutable app, auth, perimeter & security domain constants
├── schemas/              # Shared Zod request & domain validation schemas (@/schemas)
├── lib/
│   ├── audit/            # Persistent immutable audit logging engine
│   ├── auth/             # HMAC-SHA256 session token generator & RBAC enforcer
│   ├── compliance/       # SOC 2, ISO 27001, PCI-DSS v4, HIPAA regulatory engine
│   ├── db/               # Prisma SQLite / Turso libSQL dual-mode client
│   ├── domain/           # FIRST.org CVSS v3.1 calculator & core business models
│   ├── events/           # Real-time Server-Sent Events (SSE) system event bus
│   ├── remediation/      # Automated GitHub PR Bot, git diff synthesis & WAF virtual patcher
│   ├── repositories/     # Clean Architecture Prisma data-access & score recalculation repositories
│   ├── reports/          # Multi-framework compliance dossiers (SARIF, HTML, Markdown)
│   ├── scanner/          # DAST crawler, Nuclei YAML, OWASP, TLS, SSRF OAST, CORS PoC, CycloneDX SBOM
│   ├── scheduler/        # Continuous scheduled scan daemon & log retention pruner
│   ├── security/         # SQLite persistent sliding-window rate limiter & SSRF firewall
│   ├── sonar/            # AST-based SAST code analyzer & Secret Leak Scanner (CWE-798)
│   └── stress/           # SRE Chaos Engine, L7 DDoS vectors, Error Budget Burn, Canary A/B
└── tests/                # 50 Vitest suites (335 tests) + 16 Playwright E2E tests (desktop & 320px mobile)
```

See [docs/ENTERPRISE_ARCHITECTURE.md](docs/ENTERPRISE_ARCHITECTURE.md) for full C4 architecture diagrams, UI wireframes, and threat modeling.

---

## Roadmap (Post-v1.0.0)

- **[Delivered in v1.x] Isolated Multi-Tenant Workspaces**: Every public signup receives a scoped `Workspace` (`FREE|PRO|ENTERPRISE`) as Owner (`ADMIN`), with strict `workspaceId` tenant isolation across targets, scans, vulnerabilities, webhooks, rules, API keys, SSE streams, and teammate invitations; cross-workspace membership switcher coming next.
- **[P1] GitHub OAuth SSO**: One-click GitHub organization authentication and repository permission sync.
- **[P2] Scheduled Executive Digests**: Automated weekly HTML/PDF security posture and compliance digests delivered via SMTP/webhook.
- **[P3 — DX & Infra] Formatting Gate & Versioned DB Migrations**: Add `prettier --check` (`format:check`) in CI for external contributors and transition from `prisma db push` to versioned `prisma migrate deploy` migrations alongside multi-tenant rollouts.
- **[P4 — AI & Agentic Security] Official Veydris MCP Server**: Expose a Model Context Protocol (MCP) server so AI coding assistants (Cursor, Claude, Antigravity) can invoke Veydris SAST, secret scanning, and SBOM audits directly in-editor.
- **[P5 — Threat Intelligence] Active Secret Validation & EPSS Scoring**: Verify whether detected tokens (AWS, GitHub, Slack) are actively live and enrich CVE triage with Exploit Prediction Scoring System (EPSS) probabilities alongside CISA KEV.
- **[P6 — Cloud-Native IaC] Terraform & Kubernetes YAML Security Rules**: Extend the CIS Dockerfile analyzer with Infrastructure-as-Code scanning for Terraform (`.tf`) and Kubernetes manifests.

---

## License

MIT © [sammy-cool](https://github.com/sammy-cool)
