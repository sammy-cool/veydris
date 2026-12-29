import type { ImportedK6Summary } from "./k6Summary";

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

/** Manual evidence must be reviewed again when any input or policy changes. */
export function manualObservationSignature(plan: LaunchPlan, run: Omit<RunObservation, "representative">): string {
  return JSON.stringify([plan, { ...run, businessChecks: run.businessChecks ?? "unknown" }]);
}

export function reviewedManualObservation(plan: LaunchPlan, run: Omit<RunObservation, "representative">, confirmation: string): RunObservation {
  const observation = { ...run, businessChecks: run.businessChecks ?? "unknown" };
  return { ...observation, representative: confirmation !== "" && confirmation === manualObservationSignature(plan, observation) };
}

function businessCheckPassed(status: RunObservation["businessChecks"]): boolean | null {
  if (status === "passed") return true;
  if (status === "failed") return false;
  return null;
}

export function evaluateLaunch(plan: LaunchPlan, run: RunObservation) {
  const demand = planLaunch(plan);
  if (!demand) return null;
  const observation = evaluateObservation(plan, demand.designRps, run);
  return observation ? { ...demand, ...observation } : null;
}

function evaluateObservation(plan: Pick<LaunchPlan, "p95LimitMs" | "successTargetPct" | "minimumDurationSec">, minimumRps: number, run: RunObservation) {
  if (!run.source.trim() || !Number.isFinite(run.durationSec) || run.durationSec <= 0 ||
      !Number.isSafeInteger(run.completed) || run.completed <= 0 || !Number.isSafeInteger(run.failed) ||
      run.failed < 0 || run.failed > run.completed || !Number.isFinite(run.p95Ms) || run.p95Ms < 0 ||
      !["none", "some", "unknown"].includes(run.droppedWork) || typeof run.representative !== "boolean") return null;
  const throughput = run.completed / run.durationSec;
  const successPct = (run.completed - run.failed) / run.completed * 100;
  if (!Number.isFinite(throughput)) return null;
  const checks = [
    { name: "Completed request rate", passed: throughput >= minimumRps, next: "Review delivered workload and compare against the planned demand." },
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
  return { throughput, successPct, checks, verdict };
}

/** A fixed five-observation review policy, not an industry certification. */
export const LAUNCH_SCENARIOS = ["baseline", "peak", "burst", "endurance", "recovery"] as const;
export type LaunchScenario = typeof LAUNCH_SCENARIOS[number];

export interface ScenarioEvidence {
  minimumRps: number;
  minimumDurationSec: number;
  reference: string;
  reviewed: boolean;
  summary: ImportedK6Summary | null;
}

export type ScenarioEvidenceSet = Record<LaunchScenario, ScenarioEvidence>;

type ScenarioVerdict = "NOT_MET" | "INCOMPLETE" | "MET_FOR_RUN";

function scenarioPolicy(plan: LaunchPlan, scenario: LaunchScenario, evidence: ScenarioEvidence) {
  const demand = planLaunch(plan);
  if (!demand) return null;
  if (scenario === "peak") return { minimumRps: demand.designRps, minimumDurationSec: plan.minimumDurationSec };
  const { minimumRps, minimumDurationSec } = evidence;
  if (scenario === "burst" && minimumRps <= demand.designRps) return null;
  if (scenario === "endurance" && minimumDurationSec <= plan.minimumDurationSec) return null;
  if (![minimumRps, minimumDurationSec].every(Number.isFinite) || minimumRps <= 0 || minimumDurationSec <= 0) return null;
  return { minimumRps, minimumDurationSec };
}

function duplicatedSummary(evidence: ScenarioEvidence, all: ScenarioEvidenceSet): boolean {
  if (!evidence.summary) return false;
  const signature = JSON.stringify(evidence.summary);
  return LAUNCH_SCENARIOS.filter((scenario) => JSON.stringify(all[scenario].summary) === signature).length > 1;
}

function evaluateScenario(plan: LaunchPlan, releaseScope: string, all: ScenarioEvidenceSet, scenario: LaunchScenario) {
  const evidence = all[scenario];
  const policy = scenarioPolicy(plan, scenario, evidence);
  const reasons: string[] = [];
  if (!policy) reasons.push("Set a valid scenario target. Burst must exceed planned peak; endurance must outlast the peak window.");
  if (!releaseScope.trim() || !evidence.reference.trim()) reasons.push("Identify the release scope and original scenario report.");
  if (!evidence.summary) reasons.push("Import a separate measured summary for this observation.");
  if (!evidence.reviewed) reasons.push("Review the workload, checks, window and revision against the scenario policy.");
  if (duplicatedSummary(evidence, all)) reasons.push("The same extracted report is assigned to multiple scenarios.");
  const result = policy && evidence.summary ? evaluateObservation({ ...plan, minimumDurationSec: policy.minimumDurationSec }, policy.minimumRps, {
    ...evidence.summary.observation, source: evidence.reference, representative: evidence.reviewed,
    businessChecks: evidence.summary.observation.businessChecks ?? "unknown",
  }) : null;
  if (!result && policy && evidence.summary) reasons.push("The observation is invalid or missing its reference.");
  // A known failed criterion is never hidden by missing evidence elsewhere.
  let verdict: ScenarioVerdict = "INCOMPLETE";
  if (result?.verdict === "NOT_MET") verdict = "NOT_MET";
  else if (reasons.length === 0 && result?.verdict === "MET_FOR_RUN") verdict = "MET_FOR_RUN";
  return { scenario, policy, result, reasons, verdict };
}

/** Evaluate five separate aggregate windows without pooling rates or percentiles. */
export function evaluateScenarioAssessment(plan: LaunchPlan, releaseScope: string, evidence: ScenarioEvidenceSet) {
  const scenarios = LAUNCH_SCENARIOS.map((scenario) => evaluateScenario(plan, releaseScope, evidence, scenario));
  const met = scenarios.filter((scenario) => scenario.verdict === "MET_FOR_RUN").length;
  const failed = scenarios.filter((scenario) => scenario.verdict === "NOT_MET").length;
  let verdict: "NOT_MET" | "INCOMPLETE" | "MET_FOR_SCENARIOS" = "INCOMPLETE";
  if (failed > 0) verdict = "NOT_MET";
  else if (met === LAUNCH_SCENARIOS.length) verdict = "MET_FOR_SCENARIOS";
  return { scenarios, met, failed, incomplete: scenarios.length - met - failed, verdict };
}
