# Security Policy

## Supported Versions

Veydris maintains active security updates for the latest stable release on `main`:

| Version | Supported | Notes |
| :--- | :---: | :--- |
| `1.0.x` (`main`) | ✅ | Active security patches & dependency updates |
| `< 1.0.0` | ❌ | Upgrade to `v1.0.0` or later |

---

## Reporting a Vulnerability

Veydris follows responsible, coordinated vulnerability disclosure. Please **do not** open public GitHub Issues for undisclosed security vulnerabilities.

- **Security Contact**: Open a private [GitHub Security Advisory](https://github.com/sammy-cool/veydris/security/advisories/new), email [priyanshu.alt191@gmail.com](mailto:priyanshu.alt191@gmail.com), or check our live RFC 9116 disclosure endpoint at `https://veydris.onrender.com/.well-known/security.txt`.
- **Response SLA**:
  - **Acknowledgement**: Within 48 hours of receipt.
  - **Triage & Assessment**: Within 5 business days.
  - **Fix & Advisory**: Prioritized patch release and CVE/GHSA credit (if requested).

## Security Architecture Highlights
- Cryptographic `HMAC-SHA256` session cookies with `HttpOnly`, `SameSite=Lax`, and Zero-Trust API RBAC (`ADMIN`, `OPERATOR`, `AUDITOR`).
- RFC 6238 TOTP Two-Factor Authentication with single-use SHA-256 backup recovery codes.
- Hardened CSP (`default-src 'self'`, `frame-ancestors 'none'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and HSTS.
- Persistent SQLite/Turso sliding-window rate limiter and application-level outbound destination validation. This validation is not a network firewall.

## Scanner request limits and deployment boundaries

The shared HTTP scanner wrapper uses a deadline from destination preflight through response consumption, disables automatic redirects, and keeps cancellation active after response headers. Its bounded text reader retains at most the requested UTF-8 byte prefix (up to 1,000,000 bytes) and has an independent read deadline. A bounded prefix is not evidence that the entire response was inspected. A timeout or body-read error is not a successful empty response.

Patch 41 pauses request-originated live scanning on both scan API routes. Explicit sample-only simulations remain available. Patch 42 separately pauses outbound alert webhook dispatch, tests and retries. Patch 43 also pauses the public subdomain discovery, Sonar connectivity, configuration change, synchronization and inbound webhook ingestion endpoints. Local inspection of user-supplied Sonar webhook JSON does not authenticate its source or write records. Existing saved settings and historical analyses are preserved. This is not a complete outbound transport inventory or network isolation. These controls do not establish complete scanner isolation. DNS preflight is not bound to the actual connection, underlying DNS work may continue after cancellation, and other outbound transports require separate review. Do not enable untrusted-user live scanning in a publicly accessible deployment until connection-time destination enforcement, explicit target authorization and deny-by-default network egress controls are implemented and verified. Use synthetic demonstrations or an isolated, authorized test environment in the meantime.

References: [OWASP SSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html) and [AbortSignal API](https://developer.mozilla.org/en-US/docs/Web/API/AbortSignal).

### Owner-collected page and traffic evidence

The page-check import API stores a versioned observation for an exact workspace target and path. It validates the supplied address as inventory metadata and makes no DNS, HTTP, or TLS requests to it. Import requires a current operator or administrator session and a matching browser origin. A transaction saves or reuses the target and inserts the immutable report under an actor- and workspace-scoped idempotency key. Reads verify workspace ownership of both the report and its target. The report retains measured booleans and counts, not response bodies, raw headers or redirect destinations. Imported evidence is a statement about the owner’s local run.

The page and traffic scripts connect to `127.0.0.1` only. The traffic script uses an explicitly confirmed request, stops on failed assertions and preserves completed observations after Ctrl+C. Its JSON can be viewed against a matching saved page path and stays in that browser. Hosted execution still requires verified destination enforcement and worker isolation. Hosting permission and workload authorization must be established separately from domain control.

See [OWASP guidance on verifying request origins](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html#using-standard-headers-to-verify-origin).

## Persisted authorization scope

Outside the test environment, signed sessions require a user ID, workspace ID, session ID and non-negative integer token version. Protected API requests and session-status reads check current persisted identity, workspace membership, revocation and role. Invalid stored roles or missing workspace identifiers do not grant access. A workspace change requires a fresh login; global logout is conditionally scoped to the current workspace and token version. Explicit malformed Authorization headers do not fall back to cookie credentials in the API authentication gate. Stateless test fixtures remain test-only.

These checks protect credential scope, not target ownership on the public Internet. They do not establish complete tenant isolation or continuous authorization throughout delayed or active scan jobs. See [OWASP Authorization](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html) and [OWASP Multi-Tenant Security](https://cheatsheetseries.owasp.org/cheatsheets/Multi_Tenant_Security_Cheat_Sheet.html).

## Workspace event-stream lifetime

The `/api/events` stream checks the original authenticated identity, workspace and role before each workspace event and idle heartbeat. Denial, a lookup error, or a five-second authorization deadline terminates the stream and discards unread application-buffered frames. Delivery is serialized and bounded by a 64 KiB pending-byte budget, 16 pending frames, and a 64 KiB stream queue; slow consumers are disconnected instead of accumulating unbounded frames. Reconnection performs normal request authorization. API key usage timestamps are recorded on connection, not each heartbeat. These controls do not retract data already sent, eliminate the small check-to-delivery race, cancel underlying database queries, or protect separate scan-progress streams. Worker admission is described separately below.

## Request-originated scan worker admission

The asynchronous, wait-mode and streamed scan API paths revalidate the original request credential immediately before worker execution. Changed role, identity, workspace, expiry or revocation denies admission. The job is claimed with a conditional database update matching its queued state, original target ID, URL, workspace and profile. A rejected claim cannot overwrite a terminal job or an already-running job owned by another worker. HTTP 202 represents acceptance, not execution; the initial response reports QUEUED, and persisted state must be consulted for subsequent status. Credential headers are retained in process memory for revalidation, not persisted in job records.

This is a worker-admission check, not continuous authorization during active scanning. A credential or target may change after the check. Initial target creation/probes, scheduled operations, active scan-progress delivery, Internet target ownership and connection-bound network isolation still require separate review. The in-process queue is not a durable or distributed worker system. See [OWASP Authorization](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html).

## Active request-originated scan authorization

After a successful worker claim, asynchronous, wait-mode and streamed scans recheck the original principal and the running job's original target URL, profile and workspace at execution checkpoints and on a five-second polling interval. The admission credential lookup and active authorization decisions have a five-second deadline; a lookup failure, denial or deadline aborts the cooperative execution signal. Only one active authorization decision per job is in flight. Streamed plugin results are checked before delivery, detected revocation errors the progress stream and discards unread application frames, and the stream queue is limited to 1 MiB (oversized frames or slow consumers terminate the stream). The original client disconnect is still honored for wait-mode and streamed scans. Async scans retain their independent worker lifetime.

The request-originated completion transaction conditionally claims the original running job before mutating findings or target posture. During completion the authorization guard checks the principal, while the transaction enforces the job scope and checks cancellation before writes and before returning. A post-transaction principal check gates response and webhook delivery. A revoked credential does not roll back an already committed transaction, and an oversized final stream frame may require retrieving the persisted result through the normal authorized scans API. Polling is not instant revocation; event-loop delays, in-flight database operations, non-cooperative DNS/TLS transports and check-to-use races remain. The guard does not release the worker slot while a non-cooperative operation is still pending. Scheduled jobs, initial target probes, public target ownership and connection-bound network isolation are not covered by this patch.

### Scheduled execution containment

Patch 35 pauses the built-in scheduled scan executor in all environments. Existing saved preferences remain in the database but do not authorize execution; enabling automatic schedules or triggering immediate scheduled execution is rejected. The settings screen and API expose the effective paused state, and no scheduled synthetic results are persisted. Patch 42 stops the retry timer as well; no automated delivery is started. Request-originated scans and target registration/health probes are not secured by this containment. Do not enable public live execution until durable target authorization, connection-bound destination enforcement and egress isolation have been verified. Previously deployed cron scripts are not revoked by this change and must be stopped separately. See the [release assurance ledger](docs/RELEASE-ASSURANCE.md).

### Target inventory containment

Patch 36 registers inventory metadata without DNS, HTTP or TLS probes in both explicit and scan-time target creation. Literal reserved destinations and internal hostname suffixes are rejected without network access. Direct target health refresh returns HTTP 409 for an existing authorized target. New records use `sslStatus: Unassessed` and a compatibility integer of 0; this does not represent a measured score or verified ownership. Target views and report summaries exclude unassessed posture; the badge and dashboard report incomplete assessment. The dashboard trend is finding-derived, not measured historical posture. Historical records and synthetic scan completion are not reclassified. Live scan preflight, other outbound transports and authorization/egress controls remain release blockers. See [OWASP SSRF prevention](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html).

### Simulation evidence boundary

Request-originated `mockMode: true` scan completion records a `SIMULATED` job with zero persisted findings, no target score/TLS/timestamp update and no scan webhook. Responses separate `sampleFindings` from `findings`; sample observations are not proof of a vulnerability. Existing records are not reclassified. Historical demo/imported data, manual findings and legacy data still require provenance review; this change does not establish measured-only workspace posture or authorize live network execution.

### Workspace data and snapshots

Application-level destructive demo reset and snapshot restore are paused. Synthetic database fixtures require isolated verification configuration; historical data may contain unclassified demo or imported records. JSON record exports are bounded, unencrypted and use an unkeyed SHA-256 checksum, not a digital signature or source-authentication mechanism. They omit webhook configuration and are not complete or consistent database backups. Keep exports private and test database-provider backup and recovery independently. See [release assurance](docs/RELEASE-ASSURANCE.md).

### Outbound alert webhook containment (Patch 42)

Saved webhook preferences do not authorize network delivery. The compatibility test endpoint returns 409 and never resolves DNS, saves preferences or sends a payload. Scan dispatch is a no-op, and the old unscoped in-memory retry queue is removed. Restart existing instances to stop old code; in-flight requests cannot be recalled. The settings API redacts endpoint URLs and disables caching; stored URLs remain plaintext at rest and require separate secret-storage review. The browser preview contains fixed sample text only. Before restoring delivery, require per-workspace endpoint authorization and configuration-version binding, connection-time destination enforcement, deny-by-default egress, bounded durable retry, idempotency and per-endpoint secret handling. Inbound webhooks, Sonar connectivity and other outbound transports are not secured by this change.
