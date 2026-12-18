# Release assurance ledger

This ledger tracks outstanding acceptance criteria after Patch 37. An implementation or a native policy test is not a production acceptance result. Update the evidence reference only after executing the corresponding verification in the actual supported environment.

| Priority | Boundary | Current implementation / remaining acceptance |
| --- | --- | --- |
| P0 | Public outbound execution | Unrestricted public live execution is not established safe. Before enabling it, enforce explicit target authorization, connection-bound destination validation and deny-by-default egress; review HTTP, DNS, TLS, WebSocket, webhook and other transports. |
| P0 | Initial target registration | Patch 36 removes DNS/HTTP/TLS probes from normal and scan-time inventory creation; direct health refresh is paused. New targets are Unassessed; recorded inventory/report summaries exclude them. Verify integration and browser flows. Dashboard suppresses its posture index and derived trends for incomplete inventory and no longer claims secure assets from absent findings. Other outbound operations and historical trend accuracy remain separate blockers. |
| P0 | Scan evidence provenance | Patch 37 records request-originated mock completions as SIMULATED, stores no vulnerability or posture changes and suppresses scan webhooks. Sample findings are separate from findings in responses and stream messages are labelled. Verify actual Prisma and browser flows. Historical scans have no trustworthy provenance; demo seeding/reset, backup imports, manual findings and live plugin evidence quality still need independent review before claiming measured posture or compliance. |
| P0 | Scheduled execution | Patch 35 removes automatic scan execution (including mock-mode persistence), preserves saved preferences and rejects enable/trigger requests. Before re-enabling, establish durable authorization, target scope, stale/duplicate-run protection and scheduler ownership/stop semantics; verify runtime. Existing webhook retry processing remains separate and unverified. |
| P0 | Active execution | Patch 34 adds bounded principal/scope checks and cooperative cancellation for request-originated jobs; verify actual Prisma/route behavior, all transport cancellation and race limits. |
| P0 | Completion and isolation | Verify scoped transaction rollback and stale-job protection, cross-workspace read/write isolation, session/API key revocation and webhook delivery boundaries with actual database tests. |
| P0 | Stream lifecycle | Verify workspace and scan-progress revocation, slow-reader disconnect, terminal-state reconciliation and reconnect behavior end to end. |
| P0 | Release gate | Execute Node 24 dependency audit, lint, typecheck, Vitest, production build, Playwright, Docker and strict release coverage. No gate reductions or unverified release tag. |
| P0 | Database reliability | Verify isolated test DBs, production remote DB connection, readiness, backup/restore and schema migration on disposable infrastructure. |
| P1 | Benchmark validity | Use authorized actual k6/Prometheus evidence; verify summary, timeline, local watch, scenarios, comparison and infrastructure review. |
| P1 | UX and accessibility | Consolidate workflows; verify responsive layouts, keyboard navigation, focus, screen reader states, loading/error/empty states, and supported browsers. |
| P1 | Claims and documentation | Audit measured versus synthetic data, product security claims, evidence provenance, onboarding and limitations against deployed behavior. |
| P1 | Observability and operations | Verify opt-in telemetry, incident handling, resource limits, service readiness, backup and recovery; document single-instance vs distributed constraints. |
| P2 | Discovery and adoption | Verify sitemap, canonical metadata, actual indexing and discoverability; assess licensing, adoption and commercial readiness using evidence. |

References: [Security policy](../SECURITY.md), [product evidence](PRODUCT-EVIDENCE.md), [EUREKA design standard](EUREKA-DESIGN-STANDARD.md).
