import { describe, it, expect } from "vitest";
import { SecurityScanOrchestrator } from "@/lib/scanner/orchestrator";

describe("Scanner: SecurityScanOrchestrator", () => {
  it("should run full scan in mock mode and return aggregated findings", async () => {
    const orchestrator = new SecurityScanOrchestrator();
    const result = await orchestrator.runScan("https://api.veydris.test", "OWASP_TOP_10", true);

    expect(result.targetUrl).toBe("https://api.veydris.test");
    expect(result.profile).toBe("OWASP_TOP_10");
    expect(result.findings.length).toBeGreaterThan(0);
    expect(result.logs.length).toBeGreaterThan(0);

    // Verify finding attributes
    const firstFinding = result.findings[0];
    expect(firstFinding.title).toBeDefined();
    expect(firstFinding.severity).toBeDefined();
    expect(firstFinding.cvssScore).toBeGreaterThanOrEqual(0);
    expect(firstFinding.remediation).toBeDefined();
  });

  it("should execute FAST_RECON with header and DNS security plugins", async () => {
    const orchestrator = new SecurityScanOrchestrator();
    const result = await orchestrator.runScan("https://api.veydris.test", "FAST_RECON", true);

    expect(result.findings.some(f => f.title.includes("Content-Security-Policy"))).toBe(true);
    expect(result.findings.some(f => f.title.includes("DMARC") || f.title.includes("SPF"))).toBe(true);
  });

  it("rejects a blocked destination instead of reporting an empty successful scan", async () => {
    const orchestrator = new SecurityScanOrchestrator();
    await expect(orchestrator.runScan("https://localhost:9999", "OWASP_TOP_10", false))
      .rejects.toThrow(/SSRF Security Violation/);
  });

  it("should correctly handle multi-part ccTLDs like .co.uk and .gov.in in DNS plugin", async () => {
    const orchestrator = new SecurityScanOrchestrator();
    const result = await orchestrator.runScan("https://sub.portal.gov.in", "FAST_RECON", true);

    expect(result.targetUrl).toBe("https://sub.portal.gov.in");
    expect(result.logs.some(l => l.includes("portal.gov.in"))).toBe(true);
  });
});
