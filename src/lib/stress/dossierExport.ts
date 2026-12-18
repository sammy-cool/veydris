import type { StressTestResult } from "./types";

function evidenceDescription(mode: StressTestResult["evidenceMode"]) {
  if (mode === "MODELLED") return "Illustrative offline model; no requests were sent to the target.";
  if (mode === "LEGACY_MIXED") return "Legacy network run containing synthetic offsets and derived estimates; not a clean measurement.";
  return "Unknown provenance; do not use these values as measured evidence.";
}

export function exportResilienceDossierMarkdown(result: StressTestResult): string {
  const status = result.statusCodes;
  const latency = result.latency;
  return `# Executive SRE Resilience & Stress Dossier

**Evidence:** ${evidenceDescription(result.evidenceMode)}
**Evaluation timestamp:** ${result.evaluatedAt}
**Target label:** ${JSON.stringify(result.targetUrl)}

## 1. Scope and limitations
These values are not verified capacity, actual regional latency, a financial-risk estimate, proof of connection recovery, a security verdict, or compliance evidence. A model or a single short run cannot establish maximum stable throughput. Use the launch readiness planner with a report from an authorized performance test.

## 2. Run parameters and reported values
- Profile: ${result.trafficPattern ?? "Not recorded"}
- Vector: ${result.attackVector ?? "Not recorded"}
- Model region setting: ${result.geoRegion ?? "Not recorded"}
- Configured concurrent workers: ${result.concurrency}
- Reported duration: ${result.durationMs / 1000} seconds
- Reported total requests: ${result.totalRequests}
- Reported average request rate: ${result.rps} requests/s

## 3. Reported latency values
| Metric | Value (ms) |
|---|---:|
| Min | ${latency.min} |
| Mean | ${latency.avg} |
| P50 | ${latency.p50} |
| P90 | ${latency.p90} |
| P95 | ${latency.p95} |
| P99 | ${latency.p99} |
| Max | ${latency.max} |

## 4. HTTP Status Code Breakdown
| Category | Reported count |
|---|---:|
| 2xx | ${status.success2xx} |
| 403 classified by model or legacy heuristic | ${status.wafMitigated403} |
| 429 | ${status.throttled429} |
| Other 4xx | ${status.clientError4xx} |
| 5xx | ${status.serverError5xx} |
| Other failures classified as timeouts | ${status.timeouts} |

## 5. Validate with actual observations
- Define acceptable request latency and successful business outcomes for the intended user journey.
- Match the measured workload, test environment, revision and observation window to the launch plan.
- Check dropped work, resource telemetry and traces before interpreting failures.
- Record separate evidence for normal traffic, peak demand, bursts, prolonged load and recovery.

References: [k6 thresholds](https://grafana.com/docs/k6/latest/using-k6/thresholds/), [website load testing](https://grafana.com/docs/k6/latest/testing-guides/load-testing-websites/), [Google SRE error budgets](https://sre.google/workbook/alerting-on-slos/).
`;
}
