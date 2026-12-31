// @vitest-environment jsdom

import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, it } from "vitest";
import { CyberThreatScorecardCard } from "@/components/stress/CyberThreatScorecardCard";
import { calculateThreatScorecard } from "@/lib/stress/threatSimulationEngine";
import type { ThreatPayloadAudit } from "@/lib/stress/types";

const record: ThreatPayloadAudit = {
  id: "record", category: "DOS", payload: "", targetParameterOrPort: "",
  mitreTactic: "T1498", blocked: true, httpStatus: 429, latencyMs: 12,
  threatVerdict: "RATE_LIMITED_429", cweReference: "", recommendation: "",
  telemetryMode: "CALIBRATED_MODEL",
};

afterEach(cleanup);

it("leaves techniques without observations unassessed in the scorecard and its display", () => {
  const scorecard = calculateThreatScorecard([record]);
  expect(scorecard.mitreCoverage.find(row => row.tacticId === "T1498")?.status).toBe("PROTECTED");
  expect(scorecard.mitreCoverage.filter(row => row.status === "UNASSESSED")).toHaveLength(3);
  render(<CyberThreatScorecardCard scorecard={scorecard} />);
  expect(screen.getAllByText("UNASSESSED")).toHaveLength(3);
});

it("shows an empty scorecard without an outcome grade or observed ratio", () => {
  const scorecard = calculateThreatScorecard([]);
  expect(scorecard).toMatchObject({ totalAttacksSimulated: 0, blockedCount: 0, bypassedCount: 0, securityPostureGrade: "UNASSESSED" });
  render(<CyberThreatScorecardCard scorecard={scorecard} />);
  expect(screen.getByText("No recorded samples")).toBeTruthy();
  expect(screen.queryByText(/% Deflected/)).toBeNull();
});

it("aggregates a mixed recorded category at the adequate threshold", () => {
  const records = [
    ...Array.from({ length: 3 }, (_, index) => ({ ...record, id: `record-${index}` })),
    { ...record, id: "other-record", blocked: false, httpStatus: 200, threatVerdict: "POTENTIAL_EXPLOIT_LEAK" as const },
    { ...record, id: "unavailable-record", blocked: false, httpStatus: 503, threatVerdict: "ORIGIN_ERROR_5XX" as const },
  ];
  const scorecard = calculateThreatScorecard(records);
  expect(scorecard).toMatchObject({ deflectionRatePct: 75, blockedCount: 3, bypassedCount: 1, inconclusiveCount: 1, securityPostureGrade: "ADEQUATE" });
  expect(scorecard.mitreCoverage.find(row => row.tacticId === "T1498")?.status).toBe("PARTIALLY_SHIELDED");
  expect(scorecard.criticalThreatAlerts).toEqual([]);
});

it("labels recorded and modelled rows as mixed regardless of order", () => {
  const stored = { ...record, id: "stored", telemetryMode: "LIVE_WIRE" as const };
  const first = calculateThreatScorecard([stored, record]);
  const second = calculateThreatScorecard([record, stored]);
  expect(first.telemetryMode).toBe("MIXED_OR_UNVERIFIED");
  expect(second.telemetryMode).toBe(first.telemetryMode);
  render(<CyberThreatScorecardCard scorecard={first} />);
  expect(screen.getByText("MIXED OR UNVERIFIED EVIDENCE")).toBeTruthy();
  expect(screen.queryByText("LIVE WIRE TELEMETRY")).toBeNull();
});

it("requires provenance for every row before describing the scorecard as observed telemetry", () => {
  const stored = { ...record, id: "stored", telemetryMode: "LIVE_WIRE" as const };
  const unknown = { ...record, id: "unknown", telemetryMode: undefined };
  expect(calculateThreatScorecard([stored, unknown]).telemetryMode).toBe("MIXED_OR_UNVERIFIED");
  expect(calculateThreatScorecard([stored]).telemetryMode).toBe("LIVE_WIRE");
  expect(calculateThreatScorecard([record]).telemetryMode).toBe("CALIBRATED_MODEL");
});

it("keeps an upstream error out of the confirmed alert list", () => {
  const origin = {
    ...record, mitreTactic: "T1190", category: "SQLI" as const, blocked: false,
    httpStatus: 503, threatVerdict: "ORIGIN_ERROR_5XX" as const,
  };
  const scorecard = calculateThreatScorecard([origin]);
  expect(scorecard.criticalThreatAlerts).toEqual([]);
  expect(scorecard.mitreCoverage.find(row => row.tacticId === "T1190")?.status).toBe("UNASSESSED");
  expect(scorecard.securityPostureGrade).toBe("UNASSESSED");
  expect(scorecard).toMatchObject({ inconclusiveCount: 1, bypassedCount: 0 });
  render(<CyberThreatScorecardCard scorecard={scorecard} />);
  expect(screen.getByText("No conclusive outcomes")).toBeTruthy();
  expect(screen.getByText("1 inconclusive")).toBeTruthy();
});

it("matches a complete technique identifier and its sub-techniques without matching longer identifiers", () => {
  const matching = { ...record, id: "sub-technique", mitreTactic: "T1498.001: Fixture sub-technique" };
  const unrelated = { ...record, id: "unknown-label", mitreTactic: "T14980: Imported label" };
  expect(calculateThreatScorecard([matching]).mitreCoverage.find(row => row.tacticId === "T1498")?.status)
    .toBe("PROTECTED");
  expect(calculateThreatScorecard([unrelated]).mitreCoverage.find(row => row.tacticId === "T1498")?.status)
    .toBe("UNASSESSED");
});

it("keeps unconfirmed recorded authentication and service outcomes labelled for review", () => {
  const outcomes: ThreatPayloadAudit[] = [
    { ...record, id: "auth", mitreTactic: "T1110", category: "BRUTE_FORCE", blocked: false, httpStatus: 401, threatVerdict: "POTENTIAL_EXPLOIT_LEAK" },
    { ...record, id: "service", mitreTactic: "T1046", category: "PORT_RECON", blocked: false, httpStatus: 200, threatVerdict: "POTENTIAL_EXPLOIT_LEAK" },
  ];
  expect(calculateThreatScorecard(outcomes).criticalThreatAlerts).toEqual([
    "Authentication category recorded an unblocked outcome. Review the supporting evidence.",
    "Service exposure category recorded an unblocked outcome. Review the supporting evidence.",
  ]);
});

it("marks contradictory imported outcomes as inconclusive before calculating counts", () => {
  const inconsistent: ThreatPayloadAudit = { ...record, blocked: false };
  const result = calculateThreatScorecard([inconsistent, record]);
  expect(result).toMatchObject({ totalAttacksSimulated: 2, blockedCount: 1, bypassedCount: 0, inconclusiveCount: 1, deflectionRatePct: 100 });
  expect(result.mitreCoverage.find(row => row.tacticId === "T1498")?.status).toBe("PROTECTED");
});

it.each([[4, "PERIMETER_AT_RISK"], [9, "SECURE_HARDENED"]] as const)("assigns the recorded grade at %s out of ten blocked", (blocked, expected) => {
  const samples = Array.from({ length: 10 }, (_, index): ThreatPayloadAudit => ({
    ...record, id: String(index), blocked: index < blocked,
    threatVerdict: index < blocked ? "RATE_LIMITED_429" : "POTENTIAL_EXPLOIT_LEAK",
  }));
  expect(calculateThreatScorecard(samples).securityPostureGrade).toBe(expected);
});

it("uses the underlying ratio for grading when the displayed ratio rounds up to a boundary", () => {
  const records = Array.from({ length: 2_001 }, (_, index): ThreatPayloadAudit => ({
    ...record, id: String(index), blocked: index < 1_800,
    threatVerdict: index < 1_800 ? "RATE_LIMITED_429" : "POTENTIAL_EXPLOIT_LEAK",
  }));
  const result = calculateThreatScorecard(records);
  expect(result.deflectionRatePct).toBe(90);
  expect(result.securityPostureGrade).toBe("ADEQUATE");
});

it("preserves the recorded counts when a mixed-provenance scorecard has no comparable grade", () => {
  const recorded = { ...record, id: "recorded", telemetryMode: "LIVE_WIRE" as const };
  const scorecard = calculateThreatScorecard([record, recorded]);
  expect(scorecard).toMatchObject({ blockedCount: 2, deflectionRatePct: 100, securityPostureGrade: "UNASSESSED" });
  render(<CyberThreatScorecardCard scorecard={scorecard} />);
  expect(screen.getByText("MIXED OR UNVERIFIED EVIDENCE")).toBeTruthy();
  expect(screen.getByText("Grade unavailable for mixed or unverified evidence")).toBeTruthy();
});

it("preserves contradictory observations without treating them as assessed outcomes", () => {
  const conflicting = { ...record, id: "conflicting", blocked: false };
  expect(calculateThreatScorecard([conflicting])).toMatchObject({
    securityPostureGrade: "UNASSESSED", inconclusiveCount: 1, blockedCount: 0, bypassedCount: 0,
  });
  expect(calculateThreatScorecard([conflicting, record])).toMatchObject({
    totalAttacksSimulated: 2, inconclusiveCount: 1, blockedCount: 1, bypassedCount: 0, deflectionRatePct: 100,
  });
});
