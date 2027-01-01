import { expect, it } from "vitest";
import { assess, measuredBuildLabel, releaseReviewMarkdown, review, type Evidence } from "@/lib/stress/localReview";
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

function buildReport(revision?: string, day = 2) {
  const report = localReport(10, day);
  for (const phase of report.phases) {
    for (const sample of phase.samples) sample.revision = revision;
  }
  return report;
}

it("compares two separately measured builds and leaves revision IDs out of PR Markdown", () => {
  const current = review(JSON.stringify(buildReport("A".repeat(40))));
  const baseline = review(JSON.stringify(buildReport("b".repeat(40), 1)));
  expect(current.build).toEqual({ state: "consistent", revision: "a".repeat(40) });
  expect(measuredBuildLabel(current.build)).toBe("Reported build aaaaaaaaaaaa · Every sample reported the same build revision.");
  const evidence: Evidence = { current, baseline, goal: "change", matched: true, limit: 30,
    outcome: "passed", journey: "Open catalog", observation: "Catalog opened" };
  const result = assess(evidence);
  expect(result.deltas).toEqual([0, 0]);
  const markdown = releaseReviewMarkdown(evidence, result);
  expect(markdown).toContain("Every sample reported the same build revision.");
  expect(markdown).not.toMatch(/a{12}|b{12}/);
});

it.each([
  { revision: undefined, state: "partial" },
  { revision: "b".repeat(40), state: "mixed" },
])("withholds timing comparisons when the current or earlier build is $state", ({ revision, state }) => {
  const report = buildReport("a".repeat(40));
  report.phases[1].samples[0].revision = revision;
  const run = review(JSON.stringify(report));
  expect(run.build).toEqual({ state });
  const evidence: Evidence = { current: run, goal: "launch", matched: true, limit: 30,
    outcome: "passed", journey: "Open catalog", observation: "Catalog opened" };
  expect(assess(evidence)).toMatchObject({ verdict: "Evidence missing", deltas: [] });
  const newer = review(JSON.stringify(buildReport("c".repeat(40), 3)));
  const result = assess({ ...evidence, goal: "change", current: newer, baseline: run });
  expect(result).toMatchObject({ verdict: "Evidence missing", deltas: [] });
  expect(result.gaps).toEqual([expect.stringContaining("Repeat the earlier run")]);
});

it("marks legacy reports as unknown and rejects malformed revision fields", () => {
  expect(review(JSON.stringify(buildReport())).build).toEqual({ state: "unknown" });
  expect(() => review(JSON.stringify(buildReport("untrusted header")))).toThrow();
});
