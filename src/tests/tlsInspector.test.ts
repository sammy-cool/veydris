import { describe, it, expect } from "vitest";
import { inspectTargetTlsAndHealth } from "@/lib/scanner/tlsInspector";

describe("Automated TLS & Health Inspector", () => {
  it("detects plain HTTP URLs and marks SSL status as None", async () => {
    const result = await inspectTargetTlsAndHealth("http://example.com");
    expect(result.sslStatus).toBe("None");
    expect(result.securityScore).toBe(65);
    expect(result.hstsEnforced).toBe(false);
  });

  it("handles malformed or unreachable URLs safely without throwing", async () => {
    const result = await inspectTargetTlsAndHealth("https://unreachable-invalid-domain-xyz-999.test");
    expect(["Unreachable", "Invalid"]).toContain(result.sslStatus);
    expect(result.securityScore).toBeLessThanOrEqual(50);
  });

  it("successfully parses live HTTPS certificates on valid hosts", async () => {
    const result = await inspectTargetTlsAndHealth("https://gitroast-dev.vercel.app");
    expect(["Valid", "Expiring"]).toContain(result.sslStatus);
    expect(result.certInfo).toBeDefined();
    if (result.certInfo?.daysRemaining !== undefined) {
      expect(result.certInfo.daysRemaining).toBeGreaterThan(0);
    }
  }, 10000);
});
