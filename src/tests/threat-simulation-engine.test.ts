import { describe, it, expect } from "vitest";
import {
  getThreatTemplatesForVector,
  buildThreatPayloadAudits,
  calculateThreatScorecard,
} from "@/lib/stress/threatSimulationEngine";
import { LoadGenerator } from "@/lib/stress/loadGenerator";

describe("Threat Simulation Engine: Vector Templates & MITRE Mapping", () => {
  it("provides specialized SQL injection payloads for SQLI_INJECTION_FLOOD", () => {
    const templates = getThreatTemplatesForVector("SQLI_INJECTION_FLOOD");

    expect(templates.length).toBeGreaterThanOrEqual(4);
    expect(templates.every((t) => t.category === "SQLI")).toBe(true);
    expect(templates.some((t) => t.payload.includes("UNION SELECT"))).toBe(true);
    expect(templates.every((t) => t.cweReference.includes("CWE-89"))).toBe(true);
    expect(templates.every((t) => t.mitreTactic.includes("T1190"))).toBe(true);
  });

  it("provides polyglot and context-escape payloads for XSS_POLYGLOT_STORM", () => {
    const templates = getThreatTemplatesForVector("XSS_POLYGLOT_STORM");

    expect(templates.length).toBeGreaterThanOrEqual(4);
    expect(templates.every((t) => t.category === "XSS")).toBe(true);
    expect(templates.some((t) => t.payload.includes("<script>"))).toBe(true);
    expect(templates.some((t) => t.payload.includes("javascript:"))).toBe(true);
    expect(templates.every((t) => t.cweReference.includes("CWE-79"))).toBe(true);
  });

  it("provides auth dictionary payloads for BRUTE_FORCE_CREDENTIAL_STUFFING", () => {
    const templates = getThreatTemplatesForVector("BRUTE_FORCE_CREDENTIAL_STUFFING");

    expect(templates.length).toBeGreaterThanOrEqual(3);
    expect(templates.every((t) => t.category === "BRUTE_FORCE")).toBe(true);
    expect(templates.some((t) => t.payload.includes("Hydra"))).toBe(true);
    expect(templates.every((t) => t.mitreTactic.includes("T1110"))).toBe(true);
  });

  it("provides TCP service sweeps for PORT_SCAN_RECON_FLOOD", () => {
    const templates = getThreatTemplatesForVector("PORT_SCAN_RECON_FLOOD");

    expect(templates.length).toBeGreaterThanOrEqual(3);
    expect(templates.every((t) => t.category === "PORT_RECON")).toBe(true);
    expect(templates.every((t) => t.mitreTactic.includes("T1046"))).toBe(true);
  });

  it("returns comprehensive mixed threat baseline for standard vectors", () => {
    const templates = getThreatTemplatesForVector("STANDARD_FLOOD");

    expect(templates.length).toBeGreaterThanOrEqual(6);
    expect(templates.some((t) => t.category === "SQLI")).toBe(true);
    expect(templates.some((t) => t.category === "XSS")).toBe(true);
    expect(templates.some((t) => t.category === "BRUTE_FORCE")).toBe(true);
  });
});

describe("Threat Simulation Engine: buildThreatPayloadAudits", () => {
  it("marks all threats as BLOCKED_BY_WAF when WAF mitigations are active", () => {
    const audits = buildThreatPayloadAudits("SQLI_INJECTION_FLOOD", false, 50);

    expect(audits.length).toBeGreaterThan(0);
    expect(audits.every((a) => a.blocked)).toBe(true);
    expect(audits.every((a) => a.httpStatus === 403)).toBe(true);
    expect(audits.every((a) => a.threatVerdict === "BLOCKED_BY_WAF")).toBe(true);
  });

  it("identifies RATE_LIMITED_429 when rate limiting is actively shedding probes", () => {
    const audits = buildThreatPayloadAudits("BRUTE_FORCE_CREDENTIAL_STUFFING", true, 0);

    expect(audits.length).toBeGreaterThan(0);
    expect(audits.some((a) => a.threatVerdict === "RATE_LIMITED_429")).toBe(true);
    expect(audits.some((a) => a.httpStatus === 429)).toBe(true);
  });

  it("flags POTENTIAL_EXPLOIT_LEAK when perimeter defense is completely unshielded", () => {
    const audits = buildThreatPayloadAudits("XSS_POLYGLOT_STORM", false, 0);

    expect(audits.some((a) => a.threatVerdict === "POTENTIAL_EXPLOIT_LEAK")).toBe(true);
    expect(audits.some((a) => !a.blocked && a.httpStatus === 200)).toBe(true);
  });
});

describe("Threat Simulation Engine: calculateThreatScorecard", () => {
  it("grades SECURE_HARDENED when all payloads are deflected", () => {
    const audits = buildThreatPayloadAudits("SQLI_INJECTION_FLOOD", true, 100);
    const scorecard = calculateThreatScorecard(audits);

    expect(scorecard.deflectionRatePct).toBe(100);
    expect(scorecard.securityPostureGrade).toBe("SECURE_HARDENED");
    expect(scorecard.blockedCount).toBe(audits.length);
    expect(scorecard.bypassedCount).toBe(0);
    expect(scorecard.criticalThreatAlerts.length).toBe(0);
    for (const row of scorecard.mitreCoverage) {
      const observed = audits.some(audit => audit.mitreTactic.startsWith(row.tacticId));
      expect(row.status).toBe(observed ? "PROTECTED" : "UNASSESSED");
    }
  });

  it("grades PERIMETER_AT_RISK and surfaces actionable alerts on bypassed exploits", () => {
    const audits = buildThreatPayloadAudits("STANDARD_FLOOD", false, 0);
    const scorecard = calculateThreatScorecard(audits);

    expect(scorecard.deflectionRatePct).toBeLessThan(100);
    expect(["PERIMETER_AT_RISK", "HIGHLY_VULNERABLE", "ADEQUATE"]).toContain(
      scorecard.securityPostureGrade
    );
    expect(scorecard.criticalThreatAlerts.length).toBeGreaterThan(0);
    expect(scorecard.criticalThreatAlerts.some((a) => a.includes("SQL Injection"))).toBe(true);
  });
});

describe("LoadGenerator: Live BAS Execution with Cyber Threat Vectors", () => {
  it("simulates SQLI_INJECTION_FLOOD and returns complete Threat Scorecard", async () => {
    const generator = new LoadGenerator();
    const result = await generator.execute({
      targetUrl: "https://api.veydris.test/v1/users",
      concurrency: 20,
      durationSec: 5,
      attackVector: "SQLI_INJECTION_FLOOD",
      mockMode: true,
    });

    expect(result.attackVector).toBe("SQLI_INJECTION_FLOOD");
    expect(result.threatScorecard).toBeDefined();
    expect(result.threatScorecard?.totalAttacksSimulated).toBeGreaterThan(0);
    expect(result.threatScorecard?.deflectionRatePct).toBeGreaterThanOrEqual(0);
    expect(result.threatAudits).toBeDefined();
    expect(result.threatAudits?.length).toBeGreaterThan(0);

    const firstAudit = result.threatAudits![0];
    expect(firstAudit.category).toBe("SQLI");
    expect(firstAudit.cweReference).toContain("CWE-89");
  });

  it("simulates XSS_POLYGLOT_STORM and captures polyglot vector audits", async () => {
    const generator = new LoadGenerator();
    const result = await generator.execute({
      targetUrl: "https://api.veydris.test/v1/comments",
      concurrency: 20,
      durationSec: 5,
      attackVector: "XSS_POLYGLOT_STORM",
      mockMode: true,
    });

    expect(result.attackVector).toBe("XSS_POLYGLOT_STORM");
    expect(result.threatScorecard).toBeDefined();
    expect(result.threatAudits?.some((a) => a.category === "XSS")).toBe(true);
  });

  it("simulates BRUTE_FORCE_CREDENTIAL_STUFFING with rate-limit defense", async () => {
    const generator = new LoadGenerator();
    const result = await generator.execute({
      targetUrl: "https://api.veydris.test/v1/auth/login",
      concurrency: 50,
      durationSec: 5,
      attackVector: "BRUTE_FORCE_CREDENTIAL_STUFFING",
      mockMode: true,
    });

    expect(result.attackVector).toBe("BRUTE_FORCE_CREDENTIAL_STUFFING");
    expect(result.threatScorecard).toBeDefined();
    expect(result.threatAudits?.some((a) => a.category === "BRUTE_FORCE")).toBe(true);
  });

  it("simulates PORT_SCAN_RECON_FLOOD and checks service discovery coverage", async () => {
    const generator = new LoadGenerator();
    const result = await generator.execute({
      targetUrl: "https://api.veydris.test",
      concurrency: 25,
      durationSec: 5,
      attackVector: "PORT_SCAN_RECON_FLOOD",
      mockMode: true,
    });

    expect(result.attackVector).toBe("PORT_SCAN_RECON_FLOOD");
    expect(result.threatScorecard).toBeDefined();
    expect(result.threatAudits?.some((a) => a.category === "PORT_RECON")).toBe(true);
  });
});
