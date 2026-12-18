import { describe, expect, it } from "vitest";
import { comparePerformance, type ComparisonBudget } from "@/lib/stress/performanceComparison";
import type { ImportedK6Summary } from "@/lib/stress/k6Summary";

function report(changes: Partial<ImportedK6Summary["observation"]> = {}): ImportedK6Summary {
  return {
    schemaVersion: "1.0.0", k6Version: "2.2.0", generatedAt: "2026-12-17T00:00:00Z", execution: "local", droppedIterations: 0,
    businessChecks: { failed: 0, total: 100 }, observation: { completed: 3600, failed: 0, durationSec: 60, p95Ms: 400, droppedWork: "none", businessChecks: "passed", ...changes },
  };
}
const budget: ComparisonBudget = { latencyIncreaseMs: 0, throughputLossRps: 0, httpFailureIncreasePp: 0, checkFailureIncreasePp: 0 };
function input() {
  return { baseline: report(), candidate: { ...report(), generatedAt: "2026-12-18T00:00:00Z" }, baselineScope: "old revision", candidateScope: "new revision", comparable: true, minimumDurationSec: 60, budget };
}

describe("performance regression comparison", () => {
  it("compares independent observations using explicit regression budgets", () => {
    expect(comparePerformance(input()).verdict).toBe("WITHIN_BUDGET");
    const candidate = { ...report({ completed: 3000, failed: 30, p95Ms: 450 }), businessChecks: { failed: 2, total: 100 } };
    const result = comparePerformance({ ...input(), candidate });
    expect(result.verdict).toBe("BUDGET_EXCEEDED");
    expect(result.rows.map((row) => row.change)).toEqual([50, -10, 1, 2]);
    expect(comparePerformance({ ...input(), candidate, budget: { latencyIncreaseMs: 50, throughputLossRps: 10, httpFailureIncreasePp: 1, checkFailureIncreasePp: 2 } }).verdict).toBe("WITHIN_BUDGET");
  });
  it("rejects identical reports or incomparable test conditions", () => {
    expect(comparePerformance({ ...input(), candidate: report() }).verdict).toBe("INCOMPLETE");
    expect(comparePerformance({ ...input(), comparable: false }).rows).toEqual([]);
    expect(comparePerformance({ ...input(), candidateScope: " " }).verdict).toBe("INCOMPLETE");
    expect(comparePerformance({ ...input(), candidate: { ...report(), execution: "cloud" } }).verdict).toBe("INCOMPLETE");
    expect(comparePerformance({ ...input(), minimumDurationSec: 61 }).verdict).toBe("INCOMPLETE");
  });
  it("preserves missing workload and check evidence and rejects invalid budgets", () => {
    expect(comparePerformance({ ...input(), candidate: { ...input().candidate, droppedIterations: null } }).verdict).toBe("INCOMPLETE");
    expect(comparePerformance({ ...input(), candidate: { ...input().candidate, droppedIterations: 1 } }).verdict).toBe("INCOMPLETE");
    expect(comparePerformance({ ...input(), candidate: { ...input().candidate, businessChecks: null } }).verdict).toBe("INCOMPLETE");
    expect(comparePerformance({ ...input(), budget: { ...budget, httpFailureIncreasePp: 101 } }).verdict).toBe("INCOMPLETE");
  });
});
