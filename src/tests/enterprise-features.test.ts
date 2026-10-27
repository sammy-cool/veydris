import { describe, it, expect } from "vitest";
import { extractDomain } from "@/lib/scanner/subdomainEnumerator";
import { CustomRulesScannerPlugin, DEFAULT_ENTERPRISE_RULES } from "@/lib/scanner/customRulesEngine";
import { loadGenerator } from "@/lib/stress/loadGenerator";

describe("Advanced Enterprise Features Suite", () => {
  describe("Subdomain Enumeration & Domain Extraction", () => {
    it("correctly extracts apex domain from simple hostnames and URLs", () => {
      expect(extractDomain("https://sub.example.com/api")).toBe("example.com");
      expect(extractDomain("staging.portal.testsite.org")).toBe("testsite.org");
      expect(extractDomain("localhost:3000")).toBe("localhost");
    });

    it("handles multi-part ccTLDs accurately (.co.uk, .gov.in)", () => {
      expect(extractDomain("https://api.service.co.uk")).toBe("service.co.uk");
      expect(extractDomain("https://portal.mybank.co.in")).toBe("mybank.co.in");
    });
  });

  describe("Custom Enterprise Security Rules Engine", () => {
    it("executes simulated mock evaluation and returns policy findings", async () => {
      const plugin = new CustomRulesScannerPlugin(DEFAULT_ENTERPRISE_RULES);
      const result = await plugin.execute({
        targetUrl: "https://mock.veydris.local",
        mockMode: true,
      });

      expect(result.pluginName).toBe("Custom Enterprise Rules Scanner");
      expect(result.findings.length).toBeGreaterThan(0);
      expect(result.findings[0].title).toContain("Information Disclosure");
      expect(result.findings[0].severity).toBe("LOW");
    });
  });

  describe("WAF Evasion & Payload Encoding Stress Tests", () => {
    it("generates mutated WAF evasion probes in calibrated mock mode", async () => {
      const result = await loadGenerator.execute({
        targetUrl: "https://api.veydris.test",
        concurrency: 10,
        durationSec: 2,
        mockMode: true,
        wafEvasion: true,
      });

      expect(result.wafEvasionProbes).toBeDefined();
      expect(result.wafEvasionProbes?.length).toBe(5);
      expect(result.wafResilienceScore).toBe(80); // 4 out of 5 blocked
      expect(result.wafEvasionProbes?.some((p) => p.technique.includes("Double URL-Encoded"))).toBe(true);
      expect(result.wafEvasionProbes?.some((p) => p.technique.includes("Client IP Header Spoofing"))).toBe(true);
    });
  });
});
