# Veydris architecture and deployment

Veydris is a Next.js App Router application for website release evidence. Its first-party preview is public. Developers collect evidence for their own applications on loopback and can save page observations to a private workspace. SQLite and remote libSQL are the supported storage paths.

## Release evidence flow

```mermaid
flowchart LR
    Visitor["Visitor"] --> Browser["Veydris in the browser"]
    Browser -->|"Same-origin reads"| Public["Veydris sitemap and public pages"]
    Owner["Developer"] --> Collector["Local page collector"]
    Collector -->|"One loopback GET"| Fixture["Developer's local app"]
    Collector -->|"Versioned JSON"| Browser
    Browser -->|"Session and JSON import"| API["Workspace page-check API"]
    API --> Repository["Page evidence repository"]
    Repository --> Database["Configured SQLite or libSQL database"]
    Database -->|"Saved runs"| Repository
    Repository --> API
    API -->|"Page history and recheck"| Browser
```

1. The homepage preview reads the instance's sitemap and checks pages on that same origin. The homepage response can also reveal linked public routes that are absent from the sitemap. The preview caps HTML reads at 64 KiB per page. Its shareable Markdown reports route observations, a first fix when available and the check limits.
2. `scripts/check-page.mjs` collects HTTP and HTML observations for one loopback path. It emits versioned JSON with observation time, a build revision when available, status, response kind and bounded checks. The file carries no raw response body. The HTTPS address used during import groups evidence by website. It does not trigger a server-side check of that address.
3. A repeat observation can resolve the missing-title finding when the earlier eligible observation measured absence and the newer one measures presence. The repository selects the prior saved observation for the same workspace, target, origin, environment and path. The comparison checks format, timestamp ordering and eligible HTML evidence. Review the title wording in the browser.
4. The separate local traffic runner writes a bounded report. The browser can open that report beside a saved page run with a matching path. The public release review at `/review` accepts its own local timing files and user-recorded browser outcomes. These views support release review without running hosted traffic.

The supplied HTTPS URL, file and optional build revision are developer-provided context. Page evidence covers the measured loopback response. Deployment identity, ownership, browser behavior and policy effectiveness require separate evidence. See [evidence limits and measurement formats](PRODUCT-EVIDENCE.md).

## Workspace and API boundaries

| Component | Responsibility |
| --- | --- |
| `src/app` | Public and workspace pages, session and API handlers. `GET /api/docs` serves the OpenAPI 3.1 document. |
| `src/lib/auth` | Session and API key validation, live membership and role checks, and session revocation. An API key carries workspace, role and expiry scope. |
| `src/lib/website-check` | Website observations, page evidence validation and before/after title comparison. |
| `src/lib/repositories/pageEvidenceRepository.ts` | Target reuse or creation, transactional import, idempotency and workspace-scoped history. |
| `prisma/schema.prisma` and `src/lib/db` | Data model and SQLite/libSQL connection selection. |

`GET /api/page-checks` accepts a session or a scoped API key for `ADMIN`, `OPERATOR` or `AUDITOR`. It returns up to 25 recent summaries. The optional `run` parameter selects the report and the preceding saved observation in the same scope, if present. The comparison can be inconclusive if the observations have incomplete evidence. A missing run and a run outside the workspace both return HTTP 404.

`POST /api/page-checks` takes the existing `{ url, evidence }` body (up to 16,384 bytes). An administrator or operator needs a live same-origin browser session and a UUID `Idempotency-Key`. The service limits import attempts, including retries, and returns `Retry-After` when throttled. The repository checks the key per workspace and user. A new save returns HTTP 201 with `{ id }`. A retry with the same website origin and evidence returns HTTP 200 with that ID. Reusing the key with another origin or report returns HTTP 409. Page-check responses carry `Cache-Control: private, no-store`.

A save reuses a root target or creates an unassessed target in the current workspace. The saved environment comes from that target. The measured response remains local evidence. Target deletion also removes associated page runs. See [the page and traffic evidence security boundary](../SECURITY.md#owner-collected-page-and-traffic-evidence).

Workspace release review can optionally request evidence for a full public GitHub commit SHA under the deployment's workspace/repository allowlist. The adapter can return up to ten same-SHA check runs or report those checks as unavailable. This lookup concerns the supplied commit. Deployment binding and private repository installation are outside this flow.

## Other records and execution boundaries

- Source review analyzes supplied files using local rules. A saved fingerprint identifies those inputs. Generated changes and WAF rules require review and validation in the intended repository or environment.
- Dependency review can use the offline advisory catalog. Explicit custom manifest submissions can query OSV. Compliance views associate stored findings with selected controls for review. Reports inherit the scope and limitations of their input records. [Report scope](REPORT-SCOPE.md)
- Network scans, automated remediation verification, active hosted load, scheduled scans, outbound alert delivery and Sonar synchronization are paused. Explicit scan simulations are sample records and leave measured assessment fields and stored findings untouched. [Release assurance](RELEASE-ASSURANCE.md)
- GitHub draft PR writes have their own administrator, repository, credential and revision controls. [Repository writes](REPOSITORY-WRITES.md)

## Persistence and operation

- **Local development.** `npm run db:sync` synchronizes the configured SQLite schema and bootstraps the default workspace without demo data. With the default local URL, the database lives at `prisma/dev.db`. The application requests WAL mode and a busy timeout for local SQLite.
- **Docker.** Build the checkout and mount a volume at `/app/data` with `DATABASE_URL=file:/app/data/veydris.db`. The container synchronizes the schema before starting the server. Supply signing and encryption secrets at runtime. Set `VEYDRIS_BUILD_REVISION` as a build argument to embed the revision of the checkout. [Docker quickstart](../README.md#quickstart-docker) · [Container acceptance](CONTAINER-ACCEPTANCE.md)
- **Remote libSQL.** `npm run db:sync` uses the remote DDL bootstrap when Turso is configured. It skips the local Prisma push. Production uses an explicit connection. The Render Blueprint requires remote storage and runs synchronization after a successful application build. Treat the free Render filesystem as ephemeral. [Render deployment](../README.md#hosted-deployment-render--turso) · [Render free instance limits](https://render.com/docs/free)
- **Recovery.** Back up the configured database before schema changes and verify restore separately. Page evidence uses an additive table. Keep it during application rollback to retain saved observations. Workspace JSON snapshots support bounded record inspection. Database backup and restore are separate operations.

## Release verification

`npm run build` generates Prisma Client and builds the application with deployment settings. `npm run build:verification` uses an isolated verification database and writes to the normal `.next` directory. Use a fresh deployment build when publishing. Changes to browser-facing `NEXT_PUBLIC_*` settings require a rebuild. [Next.js environment variables](https://nextjs.org/docs/15/app/guides/environment-variables)

The ordinary health route reports service and database state. `GET /api/health?strict=true` returns HTTP 503 when the database probe fails. Engine labels report configured availability. A valid full commit SHA supplied at build time is reported as `buildRevision`. Use revision-aware public smoke checks to confirm the expected release and discovery routes after deployment.

Branch and PR CI measure coverage and run smoke, recovery, production build and Chromium tests, with separate Windows and Docker jobs. The tagged release workflow adds strict coverage and publishes a container only after boot and restart acceptance of the exact image. GitHub release notes follow successful publication. These workflow definitions describe the gates. Use results for the release revision as evidence of what passed. [Contributing and release checks](../CONTRIBUTING.md)
