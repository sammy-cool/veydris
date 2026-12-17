# Veydris — Open-source AppSec & Security Scanner

[![CI](https://github.com/sammy-cool/veydris/actions/workflows/ci.yml/badge.svg)](https://github.com/sammy-cool/veydris/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Next.js 15](https://img.shields.io/badge/Next.js-15.5-black.svg)](https://nextjs.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.0-3178C6.svg)](https://www.typescriptlang.org/)
[![OpenAPI 3.1](https://img.shields.io/badge/OpenAPI-3.1.0-6BA539.svg)](https://veydris.onrender.com/api/docs)

**Veydris** is an open-source application security console for dynamic web scanning, static code analysis, dependency auditing and vulnerability triage. Self-host with SQLite or configure remote libSQL storage. External integrations and hosting may incur costs.

[Live instance](https://veydris.onrender.com/) · [Documentation](https://veydris.onrender.com/docs) · [Self-hosting](https://veydris.onrender.com/docs/self-hosting) · [Scanning guide](https://veydris.onrender.com/docs/security-scanning) · [API specification](https://veydris.onrender.com/api/docs) · [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

Only scan systems you own or have explicit permission to test. Findings and compliance mappings are review aids, not guarantees of security or certification. The hosted instance is not a substitute for an isolated test environment.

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

### 3. Remediation Guidance, WAF Rules & GitHub Pull Requests
- **Illustrative Code Diffs**: Example changes explain common remediation patterns. They are not patches verified against the target repository.
- **WAF Rule Export**: Generates suggested **Nginx**, **ModSecurity**, and **Cloudflare WAF** rules from findings (`/api/remediation/waf`). Review and test rules in the intended environment before applying them.
- **GitHub Pull Requests**: Creates a branch and PR from the explicit repository path and complete replacement file content supplied by the user. The UI starts in dry-run mode. A live request requires a GitHub token with the necessary repository permissions.
- **Review Before Dispatch**: Test the full replacement in the target project. Veydris does not execute a repository sandbox or prove that the proposed change remediates the finding.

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
- **Simulated Geo-Latency & Telemetry**: Adds synthetic latency offsets for selected regions and exports run telemetry. These offsets are not measurements from agents deployed in those regions.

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

## Quickstart (Docker)

Build the current checkout so the container includes your local changes:

```bash
docker build -t veydris:local .
```

Create `.env.production.local` with independent secrets generated by `openssl rand -hex 32` (run it separately for each value):

```dotenv
SESSION_SECRET=replace-with-a-generated-secret
ENCRYPTION_KEY=replace-with-a-different-generated-secret
DATABASE_URL=file:/app/data/veydris.db
ALLOW_PUBLIC_REGISTRATION=false
STRICT_ENV_CHECK=true
```

The secret file is excluded from Git and the Docker build context. Keep it outside version control. Production authentication requires `SESSION_SECRET`; the encryption key protects stored integration and MFA secrets.

```bash
docker run -d --name veydris \
  -p 127.0.0.1:3000:3000 \
  --env-file .env.production.local \
  --mount type=volume,source=veydris-data,target=/app/data \
  veydris:local
```

Open [http://localhost:3000](http://localhost:3000) and register the first workspace owner. With registration disabled, later users need an invitation. The named volume preserves the local database when the container is replaced; retain backups before schema changes. Public deployment also needs a configured HTTPS reverse proxy and the correct public app origin.

You can use a published GHCR release image instead after checking that the desired release exists. A previously published image will not contain unpushed local patches.

---

## Quickstart (Local Development)

### Prerequisites
- Node.js 24.24.0 LTS and npm 11.21.3 (local development and CI use `.nvmrc`; Docker tracks Node 24 Alpine)

### 1. Clone & Install
```bash
git clone https://github.com/sammy-cool/veydris.git
cd veydris
npm ci
```

### 2. Initialize a fresh local database
```bash
npm run db:push
npx prisma generate
```

The Prisma CLI, generated client and libSQL adapter use the same pinned Prisma 7 version. Local `file:./dev.db` still resolves to `prisma/dev.db`; existing SQLite timestamps retain their epoch-millisecond format. Both the application and maintenance scripts share this connection configuration. Prisma CLI reads `.env`; the npm database scripts load it explicitly.

Optional: `npm run db:seed` inserts demo fixtures and known demo credentials only when the checked local application tables are empty. `npm run db:seed:demo` explicitly deletes existing targets and related records before inserting fixtures; use it only on a disposable local database. Neither mode creates demo data in production; the destructive reset is rejected in production and on remote databases. Normal `setup` and `db:sync` only initialize schema/workspace state, not demo records. Never use demo credentials on a public instance.

### 3. Launch Development Server
```bash
npm run dev
```
Open [http://localhost:3000](http://localhost:3000) in your browser.

**Workspace Onboarding & Access Modes:**
- **Public Multi-Tenant SaaS (`ALLOW_PUBLIC_REGISTRATION="true"`)**: Every visitor who signs up at `/register` automatically receives their own isolated **Workspace** as Workspace Owner (`ADMIN`) and can invite teammates with `ADMIN`, `OPERATOR`, or `AUDITOR` roles.
- **Private Invite-Only Perimeter (`ALLOW_PUBLIC_REGISTRATION="false"`)**: The first registered account becomes `ADMIN`, and all subsequent public signups return `403 Forbidden`; new teammates join only via time-limited single-use invite links generated by the Workspace Admin in Settings.

---

## Hosted deployment (Render & Turso)

Use the [Render Blueprint](render.yaml) or configure a web service manually. Review current [Render pricing](https://render.com/pricing) and [Turso pricing](https://turso.tech/pricing) before deploying. Free-tier availability, limits and billing requirements are provider-specific.

- Build: `npm ci --include=dev && npm run build && npm run db:sync`
- Start: `npm run start`
- Health check: `/api/health`; use `/api/health?strict=true` to check database readiness as well.
- After deployment, run `node scripts/smoke-live.mjs https://veydris.onrender.com` or manually dispatch the **Live Deployment Smoke Test** workflow. This checks the homepage, all three public documentation pages, strict database readiness, the expected sitemap entries and robots directives, and the unauthenticated dashboard redirect; it does not verify authenticated functionality or scan engines.
- Configure `SESSION_SECRET`, a separate `ENCRYPTION_KEY`, `TURSO_DATABASE_URL` and `TURSO_AUTH_TOKEN` in the hosting environment. Generate independent secrets with `openssl rand -hex 32`.
- Set `ALLOW_PUBLIC_REGISTRATION=false` for invite-only deployment; enable public registration only after reviewing isolation and abuse controls.
- Set `NEXT_PUBLIC_APP_URL` to your public origin. Set `NEXT_PUBLIC_SENTINEL_ENABLED=false` if you do not want the external browser telemetry integration.

See [environment configuration](.env.example). Back up production data before schema synchronization. Free hosting may sleep or restart; continuous availability is not guaranteed.

---

## Search discovery

See [search and AI discovery](docs/SEARCH-DISCOVERY.md) for public documentation routes, webmaster ownership verification, sitemap submission and measurement.

## Verification & Quality Gates

Use a disposable local SQLite database initialized as shown above. Install the browser once, then run the complete verification pipeline:

```bash
npx playwright install chromium
npm run verify:all
```

`verify:all` first checks that the test toolchain loads and generates Prisma Client, then runs the native Node smoke-script tests, Vitest with application coverage, TypeScript, lint, the self-SAST scan, a production-mode verification build and Playwright. Database schema initialization remains explicit. The verification build disables external browser telemetry. The ordinary `npm run build` used for deployment keeps your configured telemetry setting. Neither build synchronizes the database.

Run `npm run doctor` to check the installed test toolchain without opening the application database. It prints the complete native-loader error chain when a platform binding cannot load. See [Dependency recovery](docs/DEPENDENCY_RECOVERY.md) for Windows installation errors and lockfile recovery.

Verification writes to the normal `.next` directory. Run a fresh `npm run build` with your deployment environment before serving a release; changing a `NEXT_PUBLIC_*` variable only at server startup cannot change the compiled browser bundle. The Render and Docker build paths already rebuild it.

Unit tests reject inherited remote database settings. The verification build and Playwright server select local SQLite explicitly; prepare a disposable local database before running them. Native CLI smoke tests create and remove their own temporary databases.

To run a stage separately, use `test:smoke`, `test:coverage`, `typecheck`, `lint`, `scan:self`, `build:verification` or `test:e2e`. Run `build:verification` before a standalone browser-test run. Playwright requires port 3100 to be free and starts its own server against the current build. CI also runs `npm audit` against the current advisory database; run that command locally when checking dependency changes.

### Coverage and SonarQube

- `npm run test:coverage` reports Vitest coverage for application source under `src/`, including pages, components and untested files. Playwright browser coverage and executable scripts outside `src/` are not measured by this report.
- `npm run test:coverage:release` requires 100% lines, statements, branches and functions in that scope. The tagged GitHub Release workflow blocks publication if this check fails. Ordinary CI reports coverage without claiming the target has been reached.
- To enable SonarQube Server analysis on main-branch pushes, create project `veydris-core` on a reachable server, set repository variable `SONAR_HOST_URL` and repository secret `SONAR_TOKEN`. Configure the server quality profile and quality gate. Analysis waits for the gate result; without the URL it is skipped. SonarJS lint is not a substitute for server analysis.

Database synchronization is an explicit operation (`npm run db:sync`). For local development, initialize a disposable local database with `npm run db:push` and `npx prisma generate` before running the verification pipeline. Render runs synchronization after a successful build; check that the service uses the updated Blueprint build command. Cloud synchronization requires `NODE_ENV=production` and does not allow demo fixtures. Back up production data before schema changes.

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
└── tests/                # Vitest suites; browser tests live in e2e/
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
