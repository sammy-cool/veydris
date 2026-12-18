# Product evidence and launch measurement

Reference review: 2026-12-17. These references define concepts and specifications, not Veydris certifications. The source revision must be tested separately.

## Launch readiness: from demand to a decision

In the dashboard, open Traffic Simulation. Use the launch readiness planner, not the illustrative threat model, to evaluate actual observations. The planner is browser-local and recalculates when inputs change; it sends no traffic or report to a server. It does not automatically ingest, authenticate or verify measurements. Export one JSON record per scenario and retain the original tool report separately.

1. Estimate expected peak visits/minute from analytics, a forecast or a business assumption. Count average in-scope requests per visit from a representative journey. Peak demand = visits/minute × requests/visit ÷ 60. Multiply by a consciously chosen headroom factor. This is a target, not capacity.
2. Choose success and latency objectives and a representative observation window for the service and user journey. Prefilled values are examples, not standards. Measure authorized staging environments with approved tools and workload isolation. Do not send test traffic to third parties without authorization.
3. Enter the test's completed request attempts, failed attempts, reported p95 and elapsed measurement window. Define failure to include business-response checks where appropriate. Do not mix browser timings, HTTP timings, iterations and request counts. If the generator dropped scheduled work or its report does not state whether work was dropped, record that explicitly. Confirm environment, revision, workload and metric scope. Keep the original report and actual generator location.
4. Completed requests/s = completed attempts / observed seconds. Success % = 100 × (completed - failed) / completed. Compare unrounded metrics against the selected objectives. No verdict is produced for invalid or incomplete numeric inputs. Unknown dropped work or unconfirmed representative scope prevents a pass; a failed criterion takes precedence over incomplete evidence. A pass applies only to this observation.
5. Repeat for normal demand, forecast peak, bursts, prolonged load, and recovery. Use service-side CPU, memory, database and dependency telemetry to investigate symptoms; a response code or latency value alone does not identify the cause. Check client/browser performance separately. Do not extrapolate a single observation to maximum user count, safe infrastructure configuration or production availability.

References: [k6 website load testing](https://grafana.com/docs/k6/latest/testing-guides/load-testing-websites/), [k6 API testing](https://grafana.com/docs/k6/latest/testing-guides/api-load-testing/), [built-in metric definitions](https://grafana.com/docs/k6/latest/using-k6/metrics/reference/), [thresholds](https://grafana.com/docs/k6/latest/using-k6/thresholds/), [Google SRE alerting on SLOs](https://sre.google/workbook/alerting-on-slos/). Error-budget burn rate relates observed error rate to the allowed rate; a short observation does not provide the remaining error budget of a longer SLO window or financial exposure.

## Claim register (initial, not exhaustive)

| Capability | Implementation / evidence scope | Official reference | Claim boundary |
|---|---|---|---|
| Launch demand and observation comparison | `src/lib/stress/launchReadiness.ts`; user-supplied inputs, deterministic calculations and explicit checks | k6 metrics and threshold links above | Does not run traffic, certify the source report or determine max capacity |
| Offline traffic model | `src/lib/stress/loadGenerator.ts` generates synthetic values; API returns `evidenceMode: MODELLED` | Google SRE and k6 links above explain measurement concepts | No actual target contact, distributed agents, WAF verification or live telemetry |
| Legacy internal network implementation | `loadGenerator.ts` still contains internal network code and artificial geo offsets; marked `LEGACY_MIXED`; public API now rejects active traffic | k6 website testing guidance | Not a clean measurement; active public execution is restricted pending authorization, workload isolation and safety review |
| DAST | `src/lib/scanner/plugins` selected heuristic checks | [OWASP Top 10:2025](https://top10.owasp.org/2025/0x00_2025-Introduction/) | Existing category labels are partly 2021; full 2025 mapping not established |
| Static analysis and SARIF | `src/lib/sonar` rule-based and AST analysis, report exporter | [OASIS SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/) | No assertion of comprehensive vulnerability detection or schema conformance testing in this change |
| Dependency/advisory inspection | `src/lib/scanner/supplyChainEngine.ts` manifest/advisory processing | [OSV API](https://google.github.io/osv.dev/api/), [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Advisory matching is not a guarantee of completeness, freshness or exploitability |
| Threat references | `src/lib/stress/threatSimulationEngine.ts` model labels | [MITRE ATT&CK](https://attack.mitre.org/resources/) and [release history](https://attack.mitre.org/resources/updates/) | Mapping is not validated ATT&CK coverage or verified defenses |
| Compliance indicators | `src/lib/compliance/complianceEngine.ts` finding-based heuristics | Framework-specific control review required | No clean scan, readiness percentage or exported report proves compliance or certification |

OWASP currently identifies 2025 as the released Top 10; injection is A05:2025 and software supply chain failures A03:2025. Do not silently relabel persisted findings or reinterpret legacy categories: version the mappings, test every change, and keep historical reports interpretable. ATT&CK release history identifies v20 as current at review time; existing mappings need their own versioned validation. A URL being official does not make a product implementation compliant.

## Product acceptance still required

- Authorized, bounded measurement runner or approved external telemetry integration with verifiable provenance, revision, region, workload and timestamps. Real streaming, persistence, multi-run comparison, cancellation and resource budgets are not implemented by this planner.
- Independently validate the full scanner egress and tenant security model before public active execution. Existing direct engine code is not proof of safety.
- Inspect remaining public copy, dashboards, API contracts, advisory refresh and controls against actual source, versioned references and runtime evidence. The initial register above is not an exhaustive claim audit.
- Execute full lint, typecheck, build, unit/coverage, cross-browser and deployed verification before making a release claim. Keep the approved 100% release gate unchanged.
