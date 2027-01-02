import { expect, it } from "vitest";
import { comparePageEvidence, pageEvidenceSchema } from "@/lib/website-check/pageEvidence";
import { localTrafficSchema, summarizeLocalTraffic } from "@/lib/website-check/localTrafficEvidence";

function page(title: boolean | null, second: number, path = "/release-notes") {
  return pageEvidenceSchema.parse({
    format: "veydris-page-1", path, observedAt: new Date(second * 1000).toISOString(), revision: null,
    status: title === null ? 401 : 200, kind: title === null ? "blocked" : "html", bytes: 125,
    checks: { title, language: null, viewport: null, headingCount: null, canonical: null, robotsNoindex: null,
      cacheControl: null, contentSecurityPolicy: null, contentSecurityPolicyReportOnly: null, frameOptions: null },
  });
}

it("resolves only an explicit title pass for the same path and later observation", () => {
  const baseline = page(false, 1);
  expect(comparePageEvidence(baseline, page(true, 2))).toBe("Resolved");
  expect(comparePageEvidence(baseline, page(false, 2))).toBe("Still present");
  expect(comparePageEvidence(page(true, 1), page(false, 2))).toBe("New");
  expect(comparePageEvidence(page(true, 1), page(true, 2))).toBe("Passed in both");
  expect(comparePageEvidence(baseline, page(null, 2))).toBe("Inconclusive");
  expect(comparePageEvidence(baseline, page(true, 2, "/different"))).toBe("Incompatible");
  expect(comparePageEvidence(baseline, page(true, 1))).toBe("Incompatible");
});

it("rejects source claims on blocked responses, raw HTTP fields and unscoped paths", () => {
  const blocked = page(null, 2);
  expect(pageEvidenceSchema.safeParse({ ...blocked, checks: { ...blocked.checks, title: true } }).success).toBe(false);
  expect(pageEvidenceSchema.safeParse({ ...blocked, headers: "secret" }).success).toBe(false);
  expect(pageEvidenceSchema.safeParse({ ...blocked, path: "/release-notes?secret=1" }).success).toBe(false);
});

function traffic(samples: number) {
  return {
    format: "veydris-traffic-local-1", runnerVersion: 1, startedAt: new Date(0).toISOString(),
    path: "/", stopReason: "cancelled", elapsedMs: 30_000,
    counts: { attempted: samples, completed: samples, matched: samples, failed: 0, cancelled: 0, unsent: 30 - samples },
    attempts: Array.from({ length: samples }, (_, index) =>
      ({ startedAfterMs: index * 1000, durationMs: index + 1, status: 200, outcome: "matched" })),
  };
}

it("recomputes traffic denominators and nearest-rank statistics without a sparse tail estimate", () => {
  expect(localTrafficSchema.safeParse(traffic(0)).success).toBe(false);
  expect(summarizeLocalTraffic(localTrafficSchema.parse(traffic(1)))).toEqual({ rate: null, p50: 1, p95: null });
  expect(summarizeLocalTraffic(localTrafficSchema.parse(traffic(2)))).toEqual({ rate: 2 / 30, p50: 1, p95: null });
  expect(summarizeLocalTraffic(localTrafficSchema.parse(traffic(20)))).toEqual({ rate: 20 / 30, p50: 10, p95: 19 });
  const tampered = traffic(2);
  tampered.counts.matched = 3;
  expect(localTrafficSchema.safeParse(tampered).success).toBe(false);
  const burst = traffic(2);
  burst.attempts[1].startedAfterMs = 500;
  expect(localTrafficSchema.safeParse(burst).success).toBe(false);
});
