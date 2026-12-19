import { describe, it, expect } from "vitest";
import { evaluateCompliance } from "@/lib/compliance/complianceEngine";
import { VulnerabilityDto } from "@/types";

describe("Compliance Engine: Selected framework review associations", () => {
  it("keeps empty evidence unassessed", () => {
    const results = evaluateCompliance([]);

    expect(results.SOC2.readinessPercentage).toBeNull();
    expect(results.ISO27001.readinessPercentage).toBeNull();
    expect(results.PCIDSS.readinessPercentage).toBeNull();
    expect(results.HIPAA.readinessPercentage).toBeNull();

    expect(results.SOC2.controls.length).toBe(5);
    expect(results.ISO27001.controls.length).toBe(4);
    expect(results.PCIDSS.controls.length).toBe(4);
    expect(results.HIPAA.controls.length).toBe(4);
    for (const framework of Object.values(results)) {
      expect(framework.notAssessedCount).toBe(framework.totalControls);
      expect(framework.compliantCount).toBe(0);
    }
  });

  it("identifies review topics without assigning a compliance score", () => {
    const mockVulns: VulnerabilityDto[] = [
      {
        id: "vuln-1",
        title: "SQL Injection in User Search Query",
        description: "Unsanitized user query input concatenated into database query.",
        severity: "CRITICAL",
        cweId: "CWE-89",
        cveId: "CVE-2024-1234",
        cvssScore: 9.8,
        affectedUrl: "https://api.test.com/search",
        httpMethod: "POST",
        proofOfConcept: "1' OR 1=1",
        remediation: "Use parameterized queries",
        status: "OPEN",
        detectedAt: new Date().toISOString(),
        targetId: "target-1",
      },
      {
        id: "vuln-2",
        title: "Missing HSTS and Weak SSL Ciphers",
        description: "Strict transport security header missing from response.",
        severity: "HIGH",
        cweId: "CWE-693",
        cvssScore: 7.5,
        affectedUrl: "https://api.test.com",
        httpMethod: "GET",
        proofOfConcept: "Missing Strict-Transport-Security",
        remediation: "Configure HSTS",
        status: "OPEN",
        detectedAt: new Date().toISOString(),
        targetId: "target-1",
      },
    ];

    const results = evaluateCompliance(mockVulns);

    // SOC 2 should flag CC6.6 (Perimeter) and CC7.1 (Vulnerability Management)
    expect(results.SOC2.readinessPercentage).toBeNull();
    const soc2Failing = results.SOC2.controls.filter((c) => c.status === "REVIEW_REQUIRED");
    expect(soc2Failing.length).toBeGreaterThan(0);
    expect(soc2Failing.some((c) => c.code === "CC6.6")).toBe(true);

    // ISO 27001 should flag A.8.8 and A.8.20
    expect(results.ISO27001.readinessPercentage).toBeNull();
    const isoFailing = results.ISO27001.controls.filter((c) => c.status === "REVIEW_REQUIRED");
    expect(isoFailing.some((c) => c.code === "A.8.8" || c.code === "A.8.20")).toBe(true);

    // PCI-DSS should flag Req 6.3 & Req 6.4
    expect(results.PCIDSS.readinessPercentage).toBeNull();
    const pciFailing = results.PCIDSS.controls.filter((c) => c.status === "REVIEW_REQUIRED");
    expect(pciFailing.some((c) => c.code === "Req 6.3" || c.code === "Req 6.4")).toBe(true);
  });

  it("does not treat recorded resolution as control verification", () => {
    const resolvedVuln: VulnerabilityDto = {
      id: "vuln-resolved",
      title: "SQL Injection in User Search Query",
      description: "Resolved query vulnerability.",
      severity: "CRITICAL",
      cweId: "CWE-89",
      cvssScore: 9.8,
      affectedUrl: "https://api.test.com/search",
      httpMethod: "POST",
      proofOfConcept: "Verified fixed",
      remediation: "Applied parameterized queries",
      status: "RESOLVED",
      detectedAt: new Date().toISOString(),
      targetId: "target-1",
    };

    const results = evaluateCompliance([resolvedVuln]);
    expect(results.SOC2.readinessPercentage).toBeNull();
    expect(results.PCIDSS.readinessPercentage).toBeNull();
    expect(results.SOC2.reviewRequiredCount).toBe(0);
    expect(results.SOC2.controls.every((control) => control.status === "NOT_ASSESSED")).toBe(true);
  });
});
