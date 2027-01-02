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
npm run db:push
npx prisma generate
npm run dev
```

Do not point local tests at production or remote databases. Demo seeding is optional and destructive; see the [README](README.md).

## Before opening a pull request

```bash
npx playwright install chromium
npm run verify:all
```

Report actual results and any skipped checks. Include regression tests for behavior changes, and update documentation and API contracts when applicable. For local release acceptance, use `npm run verify:release` (full verification followed by strict release coverage). Ordinary CI reports coverage separately.

`verify:all` checks the toolchain, audits dependencies and provisions separate temporary verification databases. The wrapper generates Prisma Client, initializes the schema and cleans up the temporary database; do not manually push the schema to your development database for tests. For installation failures, missing native bindings, a deleted lockfile, or Windows recovery commands, see [Dependency recovery](docs/DEPENDENCY_RECOVERY.md).

### Reading a complete verification report

Run `npm run verify:complete` to collect strict coverage and results from every independent stage in one pass. A failed build blocks browser tests. The optional `-- --live` flag also checks the public deployment. To exercise the reporting logic by itself, run `node --test scripts/verify-complete.test.mjs` with development dependencies installed. This uses disposable fixtures.

Open the exact `coverage/verification-*/results.json` path printed by the command. The verifier updates it at stage boundaries. During a run, `running` identifies the active stage and `pending` identifies work still queued. A finalized report has a `finishedAt` timestamp. Check each stage’s `status`, `exitCode`, and any `signal` or `reason`. A failed or blocked stage makes the overall exit code nonzero.

Vitest writes `strict/coverage-summary.json` inside that run’s directory, including after assertion failures. When the summary is valid, `results.json` includes the measured file count, aggregate counts, and per-file gaps ranked by missing lines and branches. A test failure still fails the stage even with zero gaps. If setup fails before Vitest writes the summary, or if its counts are invalid, the stage records the evidence error and omits `coverage`. Archive the run directory before a later coverage command cleans the default `coverage/` directory.

## Engineering standards

- Preserve authorization, workspace isolation, input validation and safe error handling.
- Prefer small, typed changes and existing abstractions.
- Check keyboard navigation, focus, responsive layouts and empty/error states for UI changes. WCAG 2.2 AA is a target, not a certification.
- Use conventional commit prefixes such as `fix:`, `feat:`, `docs:` and `test:`.
- Never include credentials, customer data or sensitive scan output in issues or pull requests.
