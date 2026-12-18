/** Demand assumptions and supplied test observations, never a network test. */
export interface LaunchPlan {
  peakVisitsPerMinute: number;
  requestsPerVisit: number;
  headroomMultiplier: number;
  p95LimitMs: number;
  successTargetPct: number;
  minimumDurationSec: number;
}

export interface RunObservation {
  source: string;
  durationSec: number;
  completed: number;
  failed: number;
  p95Ms: number;
  droppedWork: "none" | "some" | "unknown";
  representative: boolean;
  businessChecks?: "passed" | "failed" | "unknown";
}

export function planLaunch(plan: LaunchPlan) {
  const { peakVisitsPerMinute, requestsPerVisit, headroomMultiplier, p95LimitMs, successTargetPct, minimumDurationSec } = plan;
  if (![peakVisitsPerMinute, requestsPerVisit, headroomMultiplier, p95LimitMs, successTargetPct, minimumDurationSec].every(Number.isFinite) ||
      peakVisitsPerMinute <= 0 || requestsPerVisit <= 0 || headroomMultiplier < 1 || p95LimitMs <= 0 ||
      successTargetPct <= 0 || successTargetPct > 100 || minimumDurationSec <= 0) return null;
  const peakRps = peakVisitsPerMinute * requestsPerVisit / 60;
  const designRps = peakRps * headroomMultiplier;
  if (!Number.isFinite(designRps) || designRps <= 0) return null;
  return { peakRps, designRps };
}

function businessCheckPassed(status: RunObservation["businessChecks"]): boolean | null {
  if (status === "passed") return true;
  if (status === "failed") return false;
  return null;
}

export function evaluateLaunch(plan: LaunchPlan, run: RunObservation) {
  const demand = planLaunch(plan);
  if (!demand || !run.source.trim() || !Number.isFinite(run.durationSec) || run.durationSec <= 0 ||
      !Number.isSafeInteger(run.completed) || run.completed <= 0 || !Number.isSafeInteger(run.failed) ||
      run.failed < 0 || run.failed > run.completed || !Number.isFinite(run.p95Ms) || run.p95Ms < 0 ||
      !["none", "some", "unknown"].includes(run.droppedWork) || typeof run.representative !== "boolean") return null;
  const throughput = run.completed / run.durationSec;
  const successPct = (run.completed - run.failed) / run.completed * 100;
  if (!Number.isFinite(throughput)) return null;
  const checks = [
    { name: "Completed request rate", passed: throughput >= demand.designRps, next: "Review delivered workload and compare against the planned demand." },
    { name: "P95 request latency", passed: run.p95Ms <= plan.p95LimitMs, next: "Inspect request traces, dependency latency and resource saturation." },
    { name: "Successful request rate", passed: successPct >= plan.successTargetPct, next: "Investigate failed requests and business-response checks." },
    { name: "Observation duration", passed: run.durationSec >= plan.minimumDurationSec, next: "Collect a representative observation for the planned duration." },
    { name: "No dropped or unsent work", passed: run.droppedWork === "unknown" ? null : run.droppedWork === "none", next: "Check load-generator reporting for work that never started or was dropped." },
    { name: "Representative environment and workload", passed: run.representative ? true : null, next: "Confirm the tested revision, environment, user journey and metric scope match the plan." },
  ];
  if (run.businessChecks !== undefined) {
    checks.push({ name: "Reported application checks", passed: businessCheckPassed(run.businessChecks), next: "Review application-level check failures and confirm representative user journeys are covered." });
  }
  let verdict: "NOT_MET" | "INCOMPLETE" | "MET_FOR_RUN" = "MET_FOR_RUN";
  if (checks.some((check) => check.passed === null)) verdict = "INCOMPLETE";
  if (checks.some((check) => check.passed === false)) verdict = "NOT_MET";
  return { ...demand, throughput, successPct, checks, verdict };
}
