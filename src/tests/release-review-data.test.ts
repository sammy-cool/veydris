import { expect, it } from "vitest";
import { assess, releaseReviewMarkdown, review, type Evidence } from "@/lib/stress/localReview";
import { completedPhase, localReport } from "./release-review-fixtures";

it("retains successful timings in a stopped batch without comparing the interrupted builds", () => {
  const report = localReport(20);
  report.phases[1].samples = [
    { status: 204, ms: 24 }, { status: 200, ms: 8 },
    { status: "timeout", ms: 3000 }, { status: 201, ms: 12 },
  ];
  const current = review(JSON.stringify(report));
  expect(current.rows[1]).toMatchObject({ parallel: 4, count: 4, passed: 3, p95: 24 });
  const evidence: Evidence = {
    current, baseline: review(JSON.stringify(localReport(10, 1))),
    goal: "speed", matched: true, limit: 30, outcome: "passed",
    journey: "Open catalog", observation: "Catalog opened",
  };
  const result = assess(evidence);
  expect(result.verdict).toBe("Fix before proceeding");
  expect(result.blockers).toEqual([expect.stringContaining("Stopped (timeout)")]);
  expect(result.deltas).toEqual([]);
  expect(releaseReviewMarkdown(evidence, result)).toContain("| 4 | 3/4 | 24 ms | — | — |");
});

const stoppedPhase = { parallel: 1, samples: [{ status: 503, ms: 10 }] };
const parallelPhase = completedPhase(4, 10);
it.each([
  { reason: "a phase after the first failure", phases: [stoppedPhase, parallelPhase] },
  { reason: "a later batch after a failed batch", phases: [completedPhase(1, 10), {
    parallel: 4, samples: [...stoppedPhase.samples, ...parallelPhase.samples.slice(1, 8)],
  }] },
  { reason: "a partial parallel batch", phases: [completedPhase(1, 10), {
    parallel: 4, samples: [...parallelPhase.samples.slice(0, 2), ...stoppedPhase.samples],
  }] },
  { reason: "an unsupported stop reason", phases: [{ parallel: 1, samples: [{ status: "cancelled", ms: 10 }] }] },
])("rejects a report containing $reason", ({ phases }) => {
  expect(() => review(JSON.stringify({ ...localReport(10), phases }))).toThrow();
});

it.each([
  { reason: "another format", override: { format: "review-export" } },
  { reason: "a route with query data", override: { path: "/catalog?item=one" } },
  { reason: "an ambiguous local time", override: { started: "2026-01-02T00:00:00" } },
])("rejects $reason before accepting the timings", ({ override }) => {
  expect(() => review(JSON.stringify({ ...localReport(10), ...override }))).toThrow();
});
