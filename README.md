# Veydris | Open-source website release checks

**Check your site. Verify the fix.**

[![CI](https://github.com/sammy-cool/veydris/actions/workflows/ci.yml/badge.svg)](https://github.com/sammy-cool/veydris/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Next.js 15](https://img.shields.io/badge/Next.js-15.5-black.svg)](https://nextjs.org/)
[![OpenAPI 3.1](https://img.shields.io/badge/OpenAPI-3.1.0-6BA539.svg)](https://veydris.onrender.com/api/docs)

Run a one-click public page check on the Veydris instance you’re visiting, check your own deployed HTTPS site with its public sitemap’s opt-in, or run the checks against a local test build.

[Hosted instance](https://veydris.onrender.com/) · [Documentation](https://veydris.onrender.com/docs) · [Self-hosting](https://veydris.onrender.com/docs/self-hosting) · [Scanning guide](https://veydris.onrender.com/docs/security-scanning) · [Performance evidence](https://veydris.onrender.com/docs/performance-evidence) · [API specification](https://veydris.onrender.com/api/docs) · [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

## Check the current Veydris instance

To check your own deployed site, sign in and open **Page checks → Check a deployed website**, or follow the link from the homepage. Allow your Veydris origin to read the public sitemap and HTML responses as described on the check page. The browser examines up to six sitemap routes on another site without credentials or redirects. The report shows response and HTML findings with suggested fixes. Run it again in the same tab after deploying a fix to compare available evidence.

On the homepage, select **Check website**. The check runs in your browser against the current instance, starting from its sitemap. When the homepage is checked, its HTML links can reveal other known public pages missing from the sitemap. Results include HTTP observations, missing titles, robots indexing exclusions, and absolute canonical links that disagree with the sitemap. The check reads up to 64 KiB of HTML per page. [Google Search robots directives](https://developers.google.com/search/docs/crawling-indexing/robots-meta-tag) · [Canonical URL guidance](https://developers.google.com/search/docs/crawling-indexing/consolidate-duplicate-urls)

Keep the homepage open and select **Check again** after a fix. Under **What changed?**, the same tab compares title presence, sitemap canonical matches and robots meta exclusions in the HTML head where both checks have comparable evidence.

Choose **Share summary** on the homepage report to copy the checked routes, first fix and evidence limits as Markdown. The summary omits the deployment hostname, raw HTML and declared canonical targets.

## Page checks for your own app

Use **Page checks** in a signed-in workspace to save an observation and compare it after a fix. Start your app locally with test data and choose its exact public page path.

1. From the Veydris checkout, collect the first observation.

   ```bash
   node scripts/check-page.mjs 3000 /release-notes > page-check.json
   ```

2. In **Save a page check**, select the JSON and enter the corresponding HTTPS page URL, such as `https://your-site.example/release-notes`. Select **Save page check**. An administrator or operator can save evidence. Auditors can read saved reports. The HTTPS address groups reports for a site. The server saves the supplied observation without contacting that address.
3. If the report shows a missing title, add a descriptive title to the page and rebuild or restart your local app as needed. Run the same command and use **Import a recheck** to save the new report. A transition from missing to present is shown as **Resolved** when both observations are eligible and comparable. Open the page in a browser to review the title wording.

The collector makes one loopback GET and reads up to 64 KiB. Its report contains HTTP and HTML observations, including header presence. Browser behavior and policy effectiveness require separate evidence. **Download redacted JSON** exports the versioned observation, including its measured path.

For a local traffic smoke test, use an isolated, read-only fixture with a known response body.

```bash
node scripts/traffic-smoke-local.mjs 3000 /release-notes --confirm --expect 'Release ready'
```

The loopback runner allows up to one GET per second, 30 seconds, 30 attempts and one in flight. Each attempt expects HTTP 200 and the exact supplied body or a body digest supplied with `--expect-sha256`. Ctrl+C saves a partial file. Open **Traffic test for this page** in a saved page report to review a matching-path file. This viewer reads the traffic file in the browser. The workspace API stores the page report alone.

Page evidence is stored in an additive SQLite/libSQL table. Synchronize the schema with `npm run db:sync` during setup. For rollback, restore the previous application revision and leave the additive table in place to preserve saved reports. Removing a target through inventory also removes its page runs. The title comparison only resolves measured absence followed by measured presence under the same report format, target, environment and path. See the [security boundary](SECURITY.md#owner-collected-page-and-traffic-evidence).

For timing and browser evidence, open [Release review](https://veydris.onrender.com/review). Select **Verify a change** and run the downloadable `launch-check.mjs` against the same read-only page on both local builds. Open the newer JSON under **Local report** and the baseline under **Earlier report**. Confirm both runs used the same app, machine, test data and cache conditions to see the differences. Record the browser task and its outcome, then copy the Markdown for a pull request. The timing files stay in the browser. [Checkout walkthrough](https://veydris.onrender.com/docs/performance-evidence)

**Check your local app’s public routes.** Use Node.js 24, clone Veydris, and run `npm ci` in the checkout. Start your own app separately with test data, listening over HTTP on `127.0.0.1`, and make sure `/sitemap.xml` serves a URL list. From the Veydris checkout, run `node scripts/check-public-routes.mjs 3000`, replacing `3000` with your app’s port. If its sitemap lists your deployed URLs, add `--canonical-origin https://your-site.example` with the exact HTTPS origin. The command maps those sitemap entries to your local build and sends requests only to `127.0.0.1`. It prints a Markdown report for up to 20 routes using HEAD responses. Review route names before sharing it. Add `--json > local-routes.json` to open the report in the browser under **Docs → Check your local app’s public routes**.

Only scan systems you own or have explicit permission to test. Findings and compliance mappings are review aids, not guarantees of security or certification. The hosted instance is not a substitute for an isolated test environment.

---

## Other workspace tools

| Tool | What it provides |
| --- | --- |
| Code analysis and PR review | Local rules for caller-supplied source, secrets and Dockerfile issues. Saved analysis identifies supplied inputs by fingerprint. Repository identity, source completeness and merge approval require independent evidence. |
| Dependency review | SBOM export from supported Node.js, Python and Go manifests. The offline advisory catalog is limited. Explicit custom manifest submissions may send package names and versions to OSV for advisory lookup. |
| Inventory and findings | Target metadata, finding triage and scoped evidence exports. Newly registered targets are **Unassessed**. A manual finding disposition records a reviewer decision. DNS control and consent records are review inputs and confer no execution permission. |
| Release review | Browser-only comparison of local HTTP timing reports and user-entered browser outcomes. Workspace review can optionally look up a public GitHub commit and up to ten check runs when the deployment administrator has allowlisted the workspace and repository. The lookup establishes evidence for the supplied commit only. |
| Launch and compliance evidence | Compare supplied traffic observations with selected throughput, latency, success and duration goals. Stored findings map to selected control review topics. Capacity, release approval and control effectiveness remain outside those results. |
| Remediation guidance | Illustrative diffs and suggested WAF rules for independent review. Explicit GitHub draft PR writes require a current administrator session, a deployment-approved repository and workspace, scoped credentials and reviewed commit and file identities. |

Live network scans, active hosted traffic, automatic remediation verification, scheduled scans, live subdomain discovery, Sonar synchronization and outbound alert delivery are paused. The scan API accepts explicit sample simulations with `mockMode: true`, records terminal jobs as `SIMULATED` and returns sample findings separately. Target posture and stored finding records are unaffected by simulations. See [release assurance](docs/RELEASE-ASSURANCE.md), [report scope](docs/REPORT-SCOPE.md), [product evidence](docs/PRODUCT-EVIDENCE.md) and [repository writes](docs/REPOSITORY-WRITES.md).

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

On the fresh volume, open [http://localhost:3000/register](http://localhost:3000/register) and register the first workspace owner. With registration disabled, later users need an invitation. The named volume preserves the local database when the container is replaced; retain backups before schema changes. Public deployment also needs a configured HTTPS reverse proxy and the correct public app origin.

For a public HTTPS deployment, build with `docker build --build-arg NEXT_PUBLIC_APP_URL=https://your-veydris-instance.example -t veydris:local .` so canonical and sitemap URLs use your domain.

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
npm run db:sync
npx --no-install prisma generate
```

The Prisma CLI, generated client and libSQL adapter use the same pinned Prisma 7 version. Local `file:./dev.db` still resolves to `prisma/dev.db`; existing SQLite timestamps retain their epoch-millisecond format. Both the application and maintenance scripts share this connection configuration. Prisma CLI reads `.env`; the npm database scripts load it explicitly.

`npm run db:sync` bootstraps the default workspace without demo records. Verification scripts seed temporary test databases. Destructive demo resets and application-level snapshot restore are paused. Workspace record exports are bounded, unencrypted JSON with a checksum. Keep them private and use a tested database backup and restore process for recovery.

### 3. Launch Development Server
```bash
npm run dev
```
Open [http://localhost:3000](http://localhost:3000) in your browser.

### Workspace access

- **Public registration (`ALLOW_PUBLIC_REGISTRATION="true"`).** Each signup at `/register` creates a separate workspace with the new user as `ADMIN`. Administrators can invite teammates with `ADMIN`, `OPERATOR` or `AUDITOR` roles.
- **Invite-only production (`ALLOW_PUBLIC_REGISTRATION="false"`).** On a fresh database the first registered account becomes `ADMIN`. After bootstrap, public registration returns HTTP 403 and administrators invite teammates with time-limited single-use links. Development allows self-registration.

---

## Hosted deployment (Render & Turso)

Use the [Render Blueprint](render.yaml) or configure a web service manually. Review current [Render pricing](https://render.com/pricing) and [Turso pricing](https://turso.tech/pricing) before deploying. Free-tier availability, limits and billing requirements are provider-specific.

- Build with `npm ci --include=dev && npm run build && npm run db:sync`.
- The Blueprint starts the app with `NODE_OPTIONS="--max-old-space-size=384" npm run start`. The heap cap applies at runtime.
- The Blueprint checks `/api/health`. Use `/api/health?strict=true` to require database readiness. Engine labels report configured availability. The JSON response includes `buildRevision`, embedded at build time from Render’s `RENDER_GIT_COMMIT` or an explicit `VEYDRIS_BUILD_REVISION`. Supply the latter as a Docker build argument when building from a known commit. Builds without a valid full SHA return `null`.
- Tagged container releases require isolated boot/restart acceptance of the exact image before publishing. See [container acceptance](docs/CONTAINER-ACCEPTANCE.md).
- After an authorized deployment, run the read-only smoke check from the expected revision's checkout, or supply the full SHA as `expected_revision` when manually dispatching **Live Deployment Smoke Test**. It checks the homepage link to the deployed-site checker, the checker’s browser policy, public release review, four documentation pages, strict database readiness, sitemap, robots directives, manifest and signed-out dashboard redirect.

  ```bash
  VEYDRIS_EXPECTED_REVISION="$(git rev-parse HEAD)" node scripts/smoke-live.mjs https://your-veydris-instance.example
  ```

- With Chromium installed, run `node scripts/smoke-pages.mjs https://veydris.onrender.com` to check signed-out page navigation, return destinations and horizontal overflow at 320px and 1280px.
- Configure `SESSION_SECRET`, a separate `ENCRYPTION_KEY`, `TURSO_DATABASE_URL`, `TURSO_AUTH_TOKEN` and `VEYDRIS_REQUIRE_REMOTE_DB=true` in the hosting environment. Generate independent secrets with `openssl rand -hex 32`.
- The Blueprint sets `ALLOW_PUBLIC_REGISTRATION=true`. Set it to `false` for an invite-only deployment and update the Blueprint value for future syncs.
- Keep a fresh invite-only deployment behind private access while you create its first administrator. Once that account exists, the application requires invitations for new users.
- Set `NEXT_PUBLIC_APP_URL` to your public origin. Browser telemetry is off by default. To opt in, configure `NEXT_PUBLIC_SENTINEL_ENABLED=true`, your approved HTTPS SDK URL, project ID and browser-public ingest key before building; rebuild after changes. See `.env.example`.

See [environment configuration](.env.example). Back up production data before schema synchronization. The free Render instance can sleep and its filesystem is ephemeral. Keep deployment data in the configured remote database. See [Render free instance limits](https://render.com/docs/free).

---

## Search discovery

See [search and AI discovery](docs/SEARCH-DISCOVERY.md) for public documentation routes, webmaster ownership verification, sitemap submission and measurement.

## Verification & Quality Gates

Install the browser once, then run the complete verification pipeline. No development database initialization is needed for verification:

```bash
npx playwright install chromium
npm run verify:all
```

`verify:all` audits dependencies, checks that the test toolchain loads, and runs formatting, native smoke tests, recovery, Vitest coverage, TypeScript, lint, self-SAST, a production-mode verification build and Playwright. The unit, coverage, verification build and browser stages each generate Prisma Client and initialize a separate temporary SQLite schema; test stages also insert demo fixtures. The ordinary `npm run build` keeps deployment configuration and does not synchronize the database.

Run `npm run doctor` to check the installed test toolchain without opening the application database. It prints the complete native-loader error chain when a platform binding cannot load. See [Dependency recovery](docs/DEPENDENCY_RECOVERY.md) for Windows installation errors and lockfile recovery.

Verification writes to the normal `.next` directory. Run a fresh `npm run build` with your deployment environment before serving a release; changing a `NEXT_PUBLIC_*` variable only at server startup cannot change the compiled browser bundle. The Render and Docker build paths already rebuild it.

Use the npm verification scripts rather than invoking Vitest or Playwright directly. They replace inherited database settings, disable remote database and telemetry configuration, and use generated test secrets. Each stage removes only its own temporary database directory after its child process exits. An interrupted or forcibly terminated process can leave temporary files; inspect the OS temporary directory for `veydris-verify-*` folders only after confirming no verification process is active. This protects against accidental database selection, not arbitrary test code or all outbound network access. Native CLI smoke tests create and remove their own temporary databases.

To run a stage separately, use `format:check`, `test:smoke`, `test:coverage`, `typecheck`, `lint`, `scan:self`, `build:verification` or `test:e2e`. Run `build:verification` before a standalone browser-test run. Playwright starts its own server against the current build on port 3100 by default. Set `VEYDRIS_E2E_PORT` to an available unprivileged port if needed. CI runs `npm audit` against the current advisory database.

### External integration availability

Application-level Sonar connection tests, configuration changes, synchronization and webhook ingestion are paused, as is live subdomain discovery. Existing records and configuration are preserved. In Code Analysis → Sonar evidence, paste a supported [Sonar webhook payload](https://docs.sonarsource.com/sonarqube-cloud/discovering-sonarcloud/integrations/webhooks) to inspect its reported gate, revision and conditions locally (256 KiB, 200 conditions maximum). No upload, authentication of the payload, automatic target association, or persistence. Unknown values are not inferred. Known authorized hosts can still be registered manually as inventory metadata. See [release assurance](docs/RELEASE-ASSURANCE.md) for restoration requirements. This does not change the repository's separate SonarQube CI quality gate.

### Coverage and SonarQube

- `npm run test:coverage` reports Vitest coverage for application source under `src/`, including pages, components and untested files. Playwright browser coverage and executable scripts outside `src/` are not measured by this report.

### Collect every verification result

Use Node 24, install with `npm ci`, and install Chromium with `npx playwright install chromium`. Container acceptance uses Bash and a running Docker daemon capable of building Linux amd64 images. A registry account is unnecessary.

- `npm run verify:complete` runs dependency, smoke, SQLite restore, strict coverage, formatting, type, lint, self-scan, build, browser and container checks. Independent checks continue after a failure. Browser tests require a fresh successful build.
- `npm run verify:complete -- --live` additionally checks the public deployment. Set `RENDER_APP_URL` to your own HTTPS origin or use the default Veydris deployment. Set `VEYDRIS_EXPECTED_REVISION` to the full commit SHA to also require the matching build revision in strict health and public page, sitemap and robots responses. Without it, a pass covers the HTTP and discovery checks only.
- Open the printed `.verification/verification-*/results.json` path. Each run gets a fresh directory. A failed or blocked stage keeps the exit code nonzero. The file lists remaining coverage counts by source, sorted by missing lines and branches.
- The **Veydris Five-Pillars CI** workflow runs on pushes and pull requests targeting `main` and supports manual dispatch. It retains Windows smoke logs when that job fails. The container job builds a disposable image and checks startup and restart locally on its runner.

### Existing release checks

- `npm run verify:release` runs the entire local verification sequence followed by strict release coverage. A successful `verify:all` alone does not establish strict coverage.
- `npm run test:coverage:release` requires 100% lines, statements, branches and functions in that scope. Tags matching `v*.*.*` trigger the tagged release workflow. Its coverage and verification job must pass before the Linux amd64 candidate container is built, loaded and accepted in isolation. GHCR receives the accepted image ID. The GitHub Release is created after image publication. Ordinary CI reports coverage without claiming the target has been reached.
- To enable SonarQube Server analysis on main-branch pushes, create project `veydris-core` on a reachable server, set repository variable `SONAR_HOST_URL` and repository secret `SONAR_TOKEN`. Configure the server quality profile and quality gate. Analysis waits for the gate result; without the URL it is skipped. SonarJS lint is not a substitute for server analysis.

Database synchronization is an explicit operation (`npm run db:sync`). For local development, initialize the application database explicitly with `npm run db:sync` and `npx --no-install prisma generate`; verification does not require this. Render runs synchronization after a successful build; check that the service uses the updated Blueprint build command. Cloud synchronization requires `NODE_ENV=production` and does not allow demo fixtures. Production requires an explicit database configuration; set `VEYDRIS_REQUIRE_REMOTE_DB=true` on remote-only deployments such as the supplied Render Blueprint. Invalid remote URLs and orphaned tokens fail rather than selecting SQLite. Local Prisma database commands are disabled by default when remote storage is configured; use `npm run db:sync`. Remote production URLs require TLS and a token; use a URL without embedded credentials, query parameters or fragments. Docker starts only after database synchronization succeeds. Back up production data before schema changes.

### Drop-In GitHub Code Scanning (SARIF v2.1.0)
The [GitHub Actions workflow](.github/workflows/veydris-scan.yml) checks JavaScript and TypeScript source under `src` for code issues and secrets on pushes and pull requests targeting `main`, or on manual dispatch. The CLI includes dependency checks when the selected directory contains a `package.json`. The workflow selects `src`, so it skips the repository root manifest. It archives the SARIF report and attempts a Code Scanning upload for public repositories.

```bash
node bin/veydris.mjs sast --dir src --format sarif --output veydris.sarif --fail-on BLOCKER
```

---

## Architecture and API

The Next.js application serves public evidence viewers, authenticated workspace views and REST handlers. Local collectors are in `scripts/`, evidence contracts and services are in `src/lib/`, and Prisma backs workspace records with SQLite or libSQL. See the [architecture and deployment guide](docs/ENTERPRISE_ARCHITECTURE.md) and the OpenAPI 3.1 document at `/api/docs` on your instance.

## License

MIT © [sammy-cool](https://github.com/sammy-cool)
