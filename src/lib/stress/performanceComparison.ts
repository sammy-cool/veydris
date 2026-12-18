import type { ImportedK6Summary } from "./k6Summary";

export interface ComparisonBudget {
  latencyIncreaseMs: number;
  throughputLossRps: number;
  httpFailureIncreasePp: number;
  checkFailureIncreasePp: number;
}

interface ComparisonInput {
  minimumDurationSec: number;
  baseline: ImportedK6Summary;
  candidate: ImportedK6Summary;
  baselineScope: string;
  candidateScope: string;
  comparable: boolean;
  budget: ComparisonBudget;
}

function validBudget(budget: ComparisonBudget): boolean {
  return [budget.latencyIncreaseMs, budget.throughputLossRps, budget.httpFailureIncreasePp, budget.checkFailureIncreasePp]
    .every((value) => Number.isFinite(value) && value >= 0) &&
    budget.httpFailureIncreasePp <= 100 && budget.checkFailureIncreasePp <= 100;
}

function comparisonRow(name: string, unit: string, baseline: number, candidate: number, allowedWorsening: number, higherIsBetter = false) {
  const change = candidate - baseline;
  const worsening = higherIsBetter ? -change : change;
  // Tolerate only arithmetic roundoff at the boundary, not display rounding.
  const precision = Number.EPSILON * Math.max(Math.abs(baseline), Math.abs(candidate), allowedWorsening) * 4;
  return { name, unit, baseline, candidate, change, allowedWorsening, passed: worsening <= allowedWorsening + precision };
}

function checkRate(report: ImportedK6Summary): number | null {
  const checks = report.businessChecks;
  return checks ? checks.failed / checks.total * 100 : null;
}

function comparisonBlockers(input: ComparisonInput): string[] {
  const { baseline, candidate, baselineScope, candidateScope, comparable, minimumDurationSec } = input;
  const reasons: string[] = [];
  if (!baselineScope.trim() || !candidateScope.trim() || baselineScope.trim() === candidateScope.trim()) reasons.push("Identify both tested revisions with distinct scope labels.");
  if (!comparable) reasons.push("Confirm that both reports represent comparable test conditions.");
  if (JSON.stringify(baseline) === JSON.stringify(candidate)) reasons.push("The extracted reports are identical; select a separate observation.");
  if (baseline.k6Version !== candidate.k6Version || baseline.execution !== candidate.execution) reasons.push("Use the same k6 version and execution mode for both runs.");
  if (!Number.isFinite(minimumDurationSec) || minimumDurationSec <= 0 || [baseline, candidate].some((report) => report.observation.durationSec < minimumDurationSec)) reasons.push("Both runs must meet a valid minimum observation duration.");
  if ([baseline, candidate].some((report) => report.droppedIterations !== 0)) reasons.push("Both reports must explicitly report zero dropped iterations. Review missing or dropped workload before comparing.");
  if (!baseline.businessChecks || !candidate.businessChecks) reasons.push("Both reports must include application-check evidence.");
  return reasons;
}

/** Descriptive comparison of two imported aggregates, not a capacity or statistical-significance test. */
export function comparePerformance(input: ComparisonInput) {
  const { baseline, candidate, budget } = input;
  const baselineRps = baseline.observation.completed / baseline.observation.durationSec;
  const candidateRps = candidate.observation.completed / candidate.observation.durationSec;
  const reasons = comparisonBlockers(input);
  if (!validBudget(budget)) reasons.push("Enter finite non-negative regression budgets; percentage-point budgets cannot exceed 100.");
  if (![baselineRps, candidateRps].every(Number.isFinite)) reasons.push("Reported throughput must be finite.");
  const baseChecks = checkRate(baseline);
  const nextChecks = checkRate(candidate);
  if (reasons.length || baseChecks === null || nextChecks === null) {
    return { verdict: "INCOMPLETE" as const, reasons, rows: [] };
  }
  const rows = [
    comparisonRow("HTTP P95 latency", "ms", baseline.observation.p95Ms, candidate.observation.p95Ms, budget.latencyIncreaseMs),
    comparisonRow("Completed HTTP requests", "requests/s", baselineRps, candidateRps, budget.throughputLossRps, true),
    comparisonRow("HTTP failure rate", "pp", baseline.observation.failed / baseline.observation.completed * 100, candidate.observation.failed / candidate.observation.completed * 100, budget.httpFailureIncreasePp),
    comparisonRow("Application check failure rate", "pp", baseChecks, nextChecks, budget.checkFailureIncreasePp),
  ];
  return { verdict: rows.every((row) => row.passed) ? "WITHIN_BUDGET" as const : "BUDGET_EXCEEDED" as const, reasons, rows };
}
