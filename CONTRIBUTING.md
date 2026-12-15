# Contributing to Veydris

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

Report actual results and any skipped checks. Include regression tests for behavior changes, and update documentation and API contracts when applicable. The strict release coverage gate is `npm run test:coverage:release`; ordinary CI reports coverage separately.

`verify:all` checks that the test toolchain loads and generates Prisma Client before running tests. Database schema initialization remains explicit. For installation failures, missing native bindings, a deleted lockfile, or Windows recovery commands, see [Dependency recovery](docs/DEPENDENCY_RECOVERY.md).

## Engineering standards

- Preserve authorization, workspace isolation, input validation and safe error handling.
- Prefer small, typed changes and existing abstractions.
- Check keyboard navigation, focus, responsive layouts and empty/error states for UI changes. WCAG 2.2 AA is a target, not a certification.
- Use conventional commit prefixes such as `fix:`, `feat:`, `docs:` and `test:`.
- Never include credentials, customer data or sensitive scan output in issues or pull requests.
