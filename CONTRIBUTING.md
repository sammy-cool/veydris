# Contributing to Veydris

**Veydris | Open-source website release checks**

**Check your site. Verify the fix.**

For release-check changes, exercise the first-party preview and local workflows. Use a local fixture to collect page evidence, import it into a test workspace, then check the same path after a fix and compare the results. Use the bounded loopback runner for traffic smoke tests. Hosted checks against user-supplied sites and hosted traffic execution are paused. [First-party preview](README.md#first-party-website-check-preview) · [Local page checks](README.md#page-checks-for-your-own-app)

Use a disposable local SQLite database and only test systems you are authorized to access. Report vulnerabilities privately via [SECURITY.md](SECURITY.md).

## Local setup

Use Node.js 24.24.0 LTS (`.nvmrc`) and npm 11.21.3. Compatible newer releases within these major versions are allowed by `package.json`. npm checks `devEngines` before installation and script execution; older npm versions can crash while resolving the Vitest peer dependency graph. From a fresh clone:

```bash
npm ci --include=dev --include=optional
npm run doctor
npm run db:sync
npx --no-install prisma generate
npm run dev
```

Use a disposable database for manual checks. The setup above prepares the development database and default workspace without demo records. The verification scripts provision their own SQLite fixtures. Destructive demo resets are paused.

## Before opening a pull request

```bash
npx playwright install chromium
npm run verify:all
```

Report the tested revision, commands, affected flows, failures, measured coverage and any skipped checks. Include regression tests for behavior changes and update the corresponding API contract when applicable.

For page-check changes, `npm test -- src/tests/api-docs.test.ts src/tests/page-evidence.test.ts src/tests/page-check-api.test.ts` covers the specification, shared evidence contract, role checks and import behavior. For a built-server check, run `npm run build:verification` then `npm run test:e2e -- e2e/page-checks.spec.ts`. This uses a local fixture and isolated workspaces to exercise import, recheck, replay and isolation.

### Release gates

- [Five-Pillars CI](.github/workflows/ci.yml) runs on pushes and pull requests targeting `main` and on manual dispatch. It reports Vitest coverage and tests SQLite and CLI behavior on Windows and container boot/restart on Linux. SonarQube Server runs on push events when `SONAR_HOST_URL` is configured and needs `SONAR_TOKEN`.
- `npm run verify:release` runs full local verification followed by the strict release coverage threshold of 100% for lines, branches, functions and statements in the configured `src/` scope.
- A tag matching `v*.*.*` triggers the [tagged release workflow](.github/workflows/release.yml). The verification job must pass before the [container workflow](.github/workflows/docker-publish.yml) can publish to GHCR. That workflow boots and restarts the exact Linux amd64 candidate in isolation before publishing. The GitHub Release follows container publication.
- The [deployment smoke workflow](.github/workflows/live-smoke.yml) is a separate, read-only check. Supply the expected full commit SHA to verify the deployed revision along with the public HTTP contracts. Authenticated and mutating tests belong on isolated deployments.

`verify:all` checks the toolchain, audits dependencies and provisions separate temporary verification databases. The wrapper generates Prisma Client, initializes the schema and cleans up the temporary database; do not manually push the schema to your development database for tests. For installation failures, missing native bindings, a deleted lockfile, or Windows recovery commands, see [Dependency recovery](docs/DEPENDENCY_RECOVERY.md).

### Reading a complete verification report

Run `npm run verify:complete` to collect strict coverage and results from every independent stage in one pass. A failed build blocks browser tests. The optional `-- --live` flag also checks the public deployment. To exercise the reporting logic by itself, run `node --test scripts/verify-complete.test.mjs` with development dependencies installed. This uses disposable fixtures.

Open the exact `.verification/verification-*/results.json` path printed by the command. The verifier updates it at stage boundaries. During a run, `running` identifies the active stage and `pending` identifies work still queued. A finalized report has a `finishedAt` timestamp. Check each stage’s `status`, `exitCode`, and any `signal` or `reason`. A failed or blocked stage makes the overall exit code nonzero.

Vitest writes `strict/coverage-summary.json` inside that run’s directory, including after assertion failures. When the summary is valid, `results.json` includes the measured file count, aggregate counts, and per-file gaps ranked by missing lines and branches. A test failure still fails the stage even with zero gaps. If setup fails before Vitest writes the summary, or if its counts are invalid, the stage records the evidence error and omits `coverage`. Ordinary Vitest runs can clean `coverage/` without deleting these reports.

The default browser suite uses desktop and 320px mobile Chromium contexts. To check public reflow and the saved page-check journey in Firefox or WebKit, install the matching Playwright browser and system libraries, build with `npm run build:verification`, then opt into the corresponding project:

```bash
npx playwright install firefox
VEYDRIS_E2E_EXTRA_BROWSERS=true npm run test:e2e -- --project=desktop-firefox e2e/public-reflow.spec.ts e2e/page-checks.spec.ts
```

For WebKit, use `npx playwright install --with-deps webkit` on a supported Linux test runner and select `--project=desktop-webkit`. The tagged release workflow runs the public reflow and saved page-check tests in both Firefox and WebKit after the Chromium suite. If port 3100 is in use, set `VEYDRIS_E2E_PORT` to an unused loopback port. Playwright starts its own production server and verification database.

## Engineering standards

- Preserve authorization, workspace isolation, input validation and safe error handling.
- Prefer small, typed changes and existing abstractions.
- Check keyboard navigation, focus, responsive layouts and empty/error states for UI changes. WCAG 2.2 AA is a target, not a certification.
- Use conventional commit prefixes such as `fix:`, `feat:`, `docs:` and `test:`.
- Never include credentials, customer data or sensitive scan output in issues or pull requests.

### Loading states

Use the nearest App Router loading boundary for a route transition. Use the shared button loading state for an in-flight action and keep existing results visible during a refresh. Show an indeterminate status while discovering work and a progress bar only when the application can count completed work. For cancellable operations, abort the request and give cancellation its own message. Skeletons should match the incoming layout and respect reduced motion.
