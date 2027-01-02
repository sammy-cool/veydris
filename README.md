# Veydris | Open-source website release checks

**Check your site. Verify the fix.**

[![CI](https://github.com/sammy-cool/veydris/actions/workflows/ci.yml/badge.svg)](https://github.com/sammy-cool/veydris/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Next.js 15](https://img.shields.io/badge/Next.js-15.5-black.svg)](https://nextjs.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.0-3178C6.svg)](https://www.typescriptlang.org/)
[![OpenAPI 3.1](https://img.shields.io/badge/OpenAPI-3.1.0-6BA539.svg)](https://veydris.onrender.com/api/docs)

Start with the first-party website check preview. For your own site, check a page on a local build, import the evidence into your workspace, and repeat the check after a fix to compare results. Run a bounded local traffic smoke test when you need response and timing evidence. Hosted checks against user-supplied sites and hosted traffic execution are paused. The hosted scan API supports sample-only DAST simulations.

[Live instance](https://veydris.onrender.com/) · [Documentation](https://veydris.onrender.com/docs) · [Self-hosting](https://veydris.onrender.com/docs/self-hosting) · [Scanning guide](https://veydris.onrender.com/docs/security-scanning) · [Performance evidence](https://veydris.onrender.com/docs/performance-evidence) · [API specification](https://veydris.onrender.com/api/docs) · [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

## First-party website check preview

The homepage preview runs in your browser against the Veydris instance you are visiting. It starts from that instance’s sitemap. When the homepage is checked, its HTML links can reveal other known public pages missing from the sitemap. Results include HTTP observations, missing titles, robots indexing exclusions, and absolute canonical links that disagree with the sitemap. It reads up to 64 KiB of HTML per page. [Google Search robots directives](https://developers.google.com/search/docs/crawling-indexing/robots-meta-tag) · [Canonical URL guidance](https://developers.google.com/search/docs/crawling-indexing/consolidate-duplicate-urls)

Choose **Share summary** on the homepage report to copy the checked routes, first fix and evidence limits as Markdown. The summary omits the deployment hostname, raw HTML and declared canonical targets.

## Page checks for your own app

Sign in and open **Page checks** from the dashboard. Start your app locally with test data and use its exact public page path.

```bash
node scripts/check-page.mjs 3000 /release-notes > page-check.json
```

Save the file with the corresponding HTTPS page address. Veydris records the address as the workspace’s website identity and labels the observation as local. Fix the finding, measure the same local path again, and save the new report to compare the title check. One read-only request inspects up to 64 KiB of the response. Review the title and browser behavior separately. Downloaded JSON contains the measured path and bounded observations.

For a local traffic smoke test, use an isolated, read-only fixture with a known response body.

```bash
node scripts/traffic-smoke-local.mjs 3000 /release-notes --confirm --expect 'Release ready'
```

The loopback runner allows up to one GET per second, 30 seconds, 30 attempts and one in flight. Each attempt expects HTTP 200 and the exact supplied body or a body digest supplied with `--expect-sha256`. Ctrl+C saves a partial file. Open **Traffic test for this page** in a saved page report to review a matching-path file. The browser keeps the traffic file local.

Page evidence is stored in an additive SQLite/libSQL table. Synchronize the schema with `npm run db:sync` during setup. For rollback, restore the previous application revision and leave the additive table in place to preserve saved reports. Removing a target through inventory also removes its page runs. The title comparison only resolves measured absence followed by measured presence under the same report format, target, environment and path. See the [security boundary](SECURITY.md#owner-collected-page-and-traffic-evidence).

[Run a free release review](https://veydris.onrender.com/review) to compare imported local HTTP timings, record your browser observations and copy a Markdown summary for a pull request. See the [checkout walkthrough](https://veydris.onrender.com/docs/performance-evidence) for an example.

**Check your local app’s public routes.** After `npm ci`, run `node scripts/check-public-routes.mjs 3000` against your own local test build. If its sitemap lists your deployed URLs, add `--canonical-origin https://your-site.example` with the exact HTTPS origin. The command maps those sitemap entries to your local build and sends requests only to `127.0.0.1`. It prints a Markdown report for up to 20 routes using HEAD responses. Review route names before sharing it. Add `--json > local-routes.json` to open the report in the browser under **Docs → Check your local app’s public routes**.

Only scan systems you own or have explicit permission to test. Findings and compliance mappings are review aids, not guarantees of security or certification. The hosted instance is not a substitute for an isolated test environment.

---

## Historical interface examples

These screenshots predate the current review workflow. They are not current capability evidence, verified posture or measured attack outcomes.

| DEFCON SOC Command Center | Cyber Attack & Threat Scorecard (BAS) |
| :---: | :---: |
| ![DEFCON SOC Command Center](docs/screenshots/dashboard-overview.png) | ![BAS Cyber Threat Scorecard](docs/screenshots/bas-scorecard.png) |

| Virtual Patching Studio (Nginx / ModSecurity / Cloudflare) | SBOM & Supply Chain (CycloneDX v1.5 + OWASP A06) |
| :---: | :---: |
| ![Virtual Patching WAF Studio](docs/screenshots/virtual-patch-waf.png) | ![SBOM & Supply Chain Dashboard](docs/screenshots/supply-chain-sbom.png) |

---

## Additional release and security tools

Veydris also provides static code analysis, dependency auditing, finding triage and performance evidence review. Self-host with SQLite or configure remote libSQL storage. External integrations and hosting may incur costs.

### 1. Sample DAST simulations

Hosted live network scanning is paused. The scan API accepts explicit `mockMode: true` simulations and records the job as `SIMULATED`. Sample results leave stored findings and target posture unchanged. Generated CI DAST workflows are paused. Review previously copied workflows before using them as release gates.

### 2. Static Application Security Testing (SAST) & Code Quality
- **TypeScript Compiler AST Traversal**: Analyzes real Abstract Syntax Trees (`ts.createSourceFile`) for dangerous AST calls (`eval`, `Function()`, `innerHTML`, unsanitized SQL string concatenations).
- **Advanced CWE Top 25 Rules**: Traversal rules detecting Prototype Pollution (S6105 / CWE-1321), Path Traversal (S2083 / CWE-22), and Zip Slip archive extraction vulnerabilities (S6096 / CWE-29).
- **Hardcoded Secret & Credential Leak Scanner**: Detects AWS IAM keys, GitHub PATs, private PEM blocks, Stripe live keys, DB credential URIs, and high-entropy secrets (CWE-798) with automatic redaction across SAST and PR reviews.
- **CIS Docker Benchmark & Container Analyzer**: Audits `Dockerfile` / `Containerfile` configs for privileged `USER root`, `:latest` base tags, `ENV` secrets, remote `ADD`, `curl | bash`, and missing `HEALTHCHECK`.
- **Interactive Code Editor with Gutter Markers**: Visual dot indicators on code lines with hover tooltips and an issue jumper bar for rapid triage.
- **Pull Request SAST Review**: Inspects caller-supplied files (up to 4 MiB JSON) and returns local rule results and Markdown. Does not verify repository identity, revision, completeness, SonarQube status or merge approval.

### 3. Remediation Guidance, WAF Rules & GitHub Pull Requests
- **Illustrative Code Diffs**: Example changes explain common remediation patterns. They are not patches verified against the target repository.
- **WAF Rule Export**: Generates suggested **Nginx**, **ModSecurity**, and **Cloudflare WAF** rules from findings (`/api/remediation/waf`). Review and test rules in the intended environment before applying them.
- **GitHub Pull Requests**: Credential-free replacement plan by default. Explicit draft PR writes require a current administrator session, a deployment-approved workspace/repository, a scoped credential, and matching reviewed base commit and existing file blob SHAs. See [repository write assurance](docs/REPOSITORY-WRITES.md).
- **Review Before Dispatch**: Test the full replacement in the target project. Veydris does not execute a repository sandbox or prove that the proposed change remediates the finding.

- **Recorded triage, not verified fixes**: Automatic remediation verification is paused. Manual status changes remain available and audit the previous/new status in the same transaction. Review the exact source revision, authorized deployment scope and regression reports independently. `RESOLVED` is a recorded disposition, not proof of remediation.

### 3b. Polyglot SBOM & Supply Chain Security (legacy OWASP 2021 A06 mapping)
- **CycloneDX v1.5 SBOM Generator**: Extracts dependencies across **Node.js (`package.json`/`package-lock.json` → `pkg:npm/...`)**, **Python (`requirements.txt` → `pkg:pypi/...`)**, and **Go (`go.mod` → `pkg:golang/...`)** and exports valid `.cdx.json` SBOMs.
- **CVE, CISA KEV & Advisory Auditing**: Inspects a limited offline advisory matrix; explicit custom manifest submissions may send package names and versions to **OSV.dev** for separate advisory references. Bundled **CISA KEV** references are not a current catalog guarantee. No matches do not establish compliance or deployed dependency safety.

### 4. Target inventory & authorization review
- **Paginated asset inventory**: Shows registered metadata, page-scoped historical posture, and associated finding, scan and code-analysis records. Registration does not establish ownership or current security posture.
- **Authorization planning**: Prepare scope-bound review references and inspect DNS control and consent records. These records do not grant live execution. No inferred attack path, lateral-movement or blast-radius verdict is produced.

### 5. Multi-Framework Compliance Matrix Dashboard
- **Finding-based review indicators**: Heuristic mappings of findings to a subset of controls across SOC 2 Type II, ISO/IEC 27001:2022, legacy PCI DSS v4.0, and HIPAA Security Rule (45 CFR §164.312).
- **Control review suggestions**: Highlights candidate controls for manual review (`CC6.6`, `CC6.8`, `A.8.8`, `Req 6.2.4`, `§164.312(a)(1)`) based on linked findings; an absent finding does not establish control effectiveness.
- **Evidence review exports**: JSON, CSV and print-ready HTML (`/api/reports?format=html`); SARIF v2.1.0 exports unverified finding records without invented source coordinates. Returned records are bounded and labelled with scope and truncation; see [report scope](docs/REPORT-SCOPE.md). Readiness is not assessed and no report is an attestation.

### 6. Launch readiness & traffic simulation
- **Launch readiness planner:** Estimate demand from expected peak visits and in-scope requests per visit, then compare a user-supplied test observation with chosen throughput, latency, success and duration targets. Unknown or dropped work is not treated as a pass. Export the inputs and decision as JSON.
- **Offline threat model:** Illustrative scenarios, synthetic latency offsets and model-assigned outcomes are explicitly separated from test evidence. The console and `/api/stress-test` do not execute active traffic; active requests are rejected until workload isolation and target authorization are independently verified.
- **Real measurements:** Use results from an authorized test environment with [k6 thresholds](https://grafana.com/docs/k6/latest/using-k6/thresholds/) or equivalent tooling. Veydris evaluates supplied observations; it does not verify their provenance or establish maximum capacity, autoscaling behavior, actual regional latency or an SLA from one run.
- See [Product evidence and measurement guide](docs/PRODUCT-EVIDENCE.md) for the model, official references and interpretation limits.

### 7. Hardened Security, Governance & Production Infrastructure
- **Cryptographic HMAC-SHA256 Session Auth**: Signed session tokens with expiry validation and route-level role-based access control (`ADMIN`, `OPERATOR`, `AUDITOR`).
- **RFC 6238 TOTP Two-Factor Authentication**: Authenticator app compatible (Google Authenticator, Bitwarden) with QR code URI generation and clock-drift tolerance.
- **Persistent Rate Limiting**: SQLite-backed sliding window rate limiter that persists across restarts and multi-process workers.
- **SQLite High Concurrency**: Configured with Write-Ahead Logging (`PRAGMA journal_mode = WAL`), `busy_timeout = 5000ms`, and `synchronous = NORMAL`.
- **Production Nginx & Docker Compose Stack**: Production reverse proxy configuration (`deploy/nginx/nginx.conf`) with modern TLS ciphers, rate-limiting zones, and multi-service orchestration (`deploy/docker-compose.yml`).
- **Server-Sent Events (SSE)**: Real-time broadcast channel (`/api/events`) for instant client-side scan logs and system alerts.
- **Recorded posture badge (`GET /api/badge`)**: SVG status labels describe available records, not a verified grade or emergency threat tier.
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

`npm run db:seed` bootstraps the default workspace without demo records; `setup` and `db:sync` also provision schema state. Synthetic database fixtures are restricted to the temporary verification databases created by the test wrapper. Destructive demo resets and application-level snapshot restore are paused in all environments; the legacy `ALLOW_DB_RESEED` flag cannot enable them. Use simulation mode for sample observations without persisting findings. The workspace record export is bounded, unencrypted, and checksummed, not an authenticated or complete database backup. Use a tested database-level backup and recovery process; keep exports private. Existing historical records are not automatically reclassified.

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
- Health check: `/api/health`; use `/api/health?strict=true` to require database readiness. Engine labels are configured availability, not engine test results. The JSON response includes `buildRevision`, embedded at build time from Render’s `RENDER_GIT_COMMIT` or an explicit `VEYDRIS_BUILD_REVISION`. Supply the latter as a Docker build argument when building from a known commit. Builds without a valid full SHA return `null`.
- Tagged container releases require isolated boot/restart acceptance of the exact image before publishing. See [container acceptance](docs/CONTAINER-ACCEPTANCE.md).
- After deployment, run `node scripts/smoke-live.mjs https://veydris.onrender.com` or manually dispatch the **Live Deployment Smoke Test** workflow. This checks the homepage, the public release review, all four public documentation pages, strict database readiness, the expected sitemap entries and robots directives, and the unauthenticated dashboard redirect; it does not verify authenticated functionality or scan engines.
- With Chromium installed, run `node scripts/smoke-pages.mjs https://veydris.onrender.com` to check signed-out page navigation, return destinations and horizontal overflow at 320px and 1280px.
- Configure `SESSION_SECRET`, a separate `ENCRYPTION_KEY`, `TURSO_DATABASE_URL`, `TURSO_AUTH_TOKEN` and `VEYDRIS_REQUIRE_REMOTE_DB=true` in the hosting environment. Generate independent secrets with `openssl rand -hex 32`.
- Set `ALLOW_PUBLIC_REGISTRATION=false` for invite-only deployment; enable public registration only after reviewing isolation and abuse controls.
- Set `NEXT_PUBLIC_APP_URL` to your public origin. Browser telemetry is off by default. To opt in, configure `NEXT_PUBLIC_SENTINEL_ENABLED=true`, your approved HTTPS SDK URL, project ID and browser-public ingest key before building; rebuild after changes. See `.env.example`.

See [environment configuration](.env.example). Back up production data before schema synchronization. Free hosting may sleep or restart; continuous availability is not guaranteed.

---

## Search discovery

See [search and AI discovery](docs/SEARCH-DISCOVERY.md) for public documentation routes, webmaster ownership verification, sitemap submission and measurement.

## Verification & Quality Gates

Install the browser once, then run the complete verification pipeline. No development database initialization is needed for verification:

```bash
npx playwright install chromium
npm run verify:all
```

`verify:all` audits dependencies, checks that the test toolchain loads, and runs native smoke tests, Vitest coverage, TypeScript, lint, self-SAST, a production-mode verification build and Playwright. The unit, coverage, verification build and browser stages each generate Prisma Client and initialize a separate temporary SQLite schema; test stages also insert demo fixtures. The ordinary `npm run build` keeps deployment configuration and does not synchronize the database.

Run `npm run doctor` to check the installed test toolchain without opening the application database. It prints the complete native-loader error chain when a platform binding cannot load. See [Dependency recovery](docs/DEPENDENCY_RECOVERY.md) for Windows installation errors and lockfile recovery.

Verification writes to the normal `.next` directory. Run a fresh `npm run build` with your deployment environment before serving a release; changing a `NEXT_PUBLIC_*` variable only at server startup cannot change the compiled browser bundle. The Render and Docker build paths already rebuild it.

Use the npm verification scripts rather than invoking Vitest or Playwright directly. They replace inherited database settings, disable remote database and telemetry configuration, and use generated test secrets. Each stage removes only its own temporary database directory after its child process exits. An interrupted or forcibly terminated process can leave temporary files; inspect the OS temporary directory for `veydris-verify-*` folders only after confirming no verification process is active. This protects against accidental database selection, not arbitrary test code or all outbound network access. Native CLI smoke tests create and remove their own temporary databases.

To run a stage separately, use `format:check`, `test:smoke`, `test:coverage`, `typecheck`, `lint`, `scan:self`, `build:verification` or `test:e2e`. Run `build:verification` before a standalone browser-test run. Playwright requires port 3100 to be free and starts its own server against the current build. CI also runs `npm audit` against the current advisory database; run that command locally when checking dependency changes.

### External integration availability

Application-level Sonar connection tests, configuration changes, synchronization and webhook ingestion are paused, as is live subdomain discovery. Existing records and configuration are preserved. In Code Analysis → Sonar evidence, paste a supported [Sonar webhook payload](https://docs.sonarsource.com/sonarqube-cloud/discovering-sonarcloud/integrations/webhooks) to inspect its reported gate, revision and conditions locally (256 KiB, 200 conditions maximum). No upload, authentication of the payload, automatic target association, or persistence. Unknown values are not inferred. Known authorized hosts can still be registered manually as inventory metadata. See [release assurance](docs/RELEASE-ASSURANCE.md) for restoration requirements. This does not change the repository's separate SonarQube CI quality gate.

### Coverage and SonarQube

- `npm run test:coverage` reports Vitest coverage for application source under `src/`, including pages, components and untested files. Playwright browser coverage and executable scripts outside `src/` are not measured by this report.
### Collect every verification result

Use Node 24, install with `npm ci`, and install Chromium with `npx playwright install chromium`. Container acceptance uses Bash and a running Docker daemon capable of building Linux amd64 images. A registry account is unnecessary.

- `npm run verify:complete` runs dependency, smoke, SQLite restore, strict coverage, formatting, type, lint, self-scan, build, browser and container checks. Independent checks continue after a failure. Browser tests require a fresh successful build.
- `npm run verify:complete -- --live` additionally checks the public deployment. Set `RENDER_APP_URL` to your own HTTPS origin or use the default Veydris deployment. Set `VEYDRIS_EXPECTED_REVISION` to the full commit SHA to also require the matching build revision in strict health and public page, sitemap and robots responses. Without it, a pass covers the HTTP and discovery checks only.
- Open the printed `coverage/verification-*/results.json` path. Each run gets a fresh directory. A failed or blocked stage keeps the exit code nonzero. The file lists remaining coverage counts by source, sorted by missing lines and branches.
- The Four-Pillars workflow can also run manually. Failed Windows smoke logs are retained for seven days. The container job builds a disposable image and checks startup and restart locally on its runner.

### Existing release checks

- `npm run verify:release` runs the entire local verification sequence followed by strict release coverage. A successful `verify:all` alone does not establish strict coverage.
- `npm run test:coverage:release` requires 100% lines, statements, branches and functions in that scope. The tagged GitHub Release workflow blocks publication if this check fails. Ordinary CI reports coverage without claiming the target has been reached.
- To enable SonarQube Server analysis on main-branch pushes, create project `veydris-core` on a reachable server, set repository variable `SONAR_HOST_URL` and repository secret `SONAR_TOKEN`. Configure the server quality profile and quality gate. Analysis waits for the gate result; without the URL it is skipped. SonarJS lint is not a substitute for server analysis.

Database synchronization is an explicit operation (`npm run db:sync`). For local development, initialize the application database explicitly with `npm run db:push` and `npx prisma generate`; verification does not require this. Render runs synchronization after a successful build; check that the service uses the updated Blueprint build command. Cloud synchronization requires `NODE_ENV=production` and does not allow demo fixtures. Production requires an explicit database configuration; set `VEYDRIS_REQUIRE_REMOTE_DB=true` on remote-only deployments such as the supplied Render Blueprint. Invalid remote URLs and orphaned tokens fail rather than selecting SQLite. Local Prisma database commands are disabled by default when remote storage is configured; use `npm run db:sync`. Remote production URLs require TLS and a token; use a URL without embedded credentials, query parameters or fragments. Docker starts only after database synchronization succeeds. Back up production data before schema changes.

### Drop-In GitHub Code Scanning (SARIF v2.1.0)
The [GitHub Actions workflow](.github/workflows/veydris-scan.yml) checks JavaScript and TypeScript source under `src` for code issues and secrets on pushes and pull requests targeting `main`, or on manual dispatch. The CLI includes dependency checks when the selected directory contains a `package.json`. The workflow selects `src`, so it skips the repository root manifest. It archives the SARIF report and attempts a Code Scanning upload for public repositories.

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
│   ├── targets/          # Target authorization and consent review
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
│   ├── scheduler/        # Log retention pruner (scheduled scans and webhook retries paused)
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

### Target inventory and assessment state

Registering a target saves metadata only; it does not perform network probes or verify ownership. New targets are `Unassessed` (stored score 0 is a compatibility placeholder). Direct health refresh is paused pending verified target authorization and network isolation. See [release assurance](docs/RELEASE-ASSURANCE.md) for remaining evidence and network boundaries.

**Scan simulation evidence:** `mockMode: true` records sample-only history (`SIMULATED`), returns `sampleFindings` separately from `findings`, and does not update stored vulnerabilities, TLS state, assessment time or posture. It does not dispatch a scan webhook. Existing and seeded records may contain historical or demonstration evidence; do not treat them as measured-only security assessments.

**Outbound alert webhooks:** Saved endpoint preferences are retained, but alert delivery, test pings and retries are paused pending verified destination authorization and network isolation. Settings offer a local sample payload preview, not a delivery test.
