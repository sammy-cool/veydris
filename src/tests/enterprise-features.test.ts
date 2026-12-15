import { describe, it, expect, vi } from "vitest";
import { extractDomain, enumerateSubdomains } from "@/lib/scanner/subdomainEnumerator";
import { CustomRulesScannerPlugin, DEFAULT_ENTERPRISE_RULES } from "@/lib/scanner/customRulesEngine";
import { loadGenerator } from "@/lib/stress/loadGenerator";
import { isPrivateOrReservedIp, validateSsrfTarget } from "@/lib/security/ssrfValidator";
import { checkRateLimit } from "@/lib/security/rateLimiter";

vi.mock("node:dns/promises", async (importOriginal) => ({
  ...await importOriginal<typeof import("node:dns/promises")>(),
  lookup: vi.fn(async (hostname: string) => {
    if (hostname === "public.example.test") {
      return [{ address: "93.184.216.34", family: 4 }];
    }
    if (hostname === "private.example.test") {
      return [{ address: "10.0.0.1", family: 4 }];
    }
    throw new Error(`No DNS fixture for ${hostname}`);
  }),
}));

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

    it("skips IP addresses and localhost gracefully", async () => {
      const results = await enumerateSubdomains("127.0.0.1");
      expect(results).toEqual([]);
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

  describe("SSRF Validator & Outbound Defense", () => {
    it("correctly detects private, loopback, link-local and multicast IPs", () => {
      expect(isPrivateOrReservedIp("127.0.0.1")).toBe(true);
      expect(isPrivateOrReservedIp("10.0.0.1")).toBe(true);
      expect(isPrivateOrReservedIp("192.168.1.1")).toBe(true);
      expect(isPrivateOrReservedIp("169.254.169.254")).toBe(true);
      expect(isPrivateOrReservedIp("172.16.5.4")).toBe(true);
      expect(isPrivateOrReservedIp("::1")).toBe(true);
      expect(isPrivateOrReservedIp("::127.0.0.1")).toBe(true);
      expect(isPrivateOrReservedIp("198.18.0.1")).toBe(true);
      expect(isPrivateOrReservedIp("192.0.0.1")).toBe(true);
      expect(isPrivateOrReservedIp("2002:7f00:0001::1")).toBe(true);
      expect(isPrivateOrReservedIp("2001::1")).toBe(true);
      expect(isPrivateOrReservedIp("64:ff9b:1::1")).toBe(true);
      expect(isPrivateOrReservedIp("8.8.8.8")).toBe(false);
      expect(isPrivateOrReservedIp("1.1.1.1")).toBe(false);
      // Domain names must never be classified as private IP literals
      expect(isPrivateOrReservedIp("gitroast-latest.onrender.com")).toBe(false);
      expect(isPrivateOrReservedIp("google.com")).toBe(false);
    });

    it("rejects loopback, localhost and private DNS records, and permits public DNS records", async () => {
      const res = await validateSsrfTarget("http://localhost:3000/api");
      expect(res.valid).toBe(false);
      expect(res.error).toBeDefined();

      const ipRes = await validateSsrfTarget("http://127.0.0.1/test");
      expect(ipRes.valid).toBe(false);

      const privateDomain = await validateSsrfTarget("https://private.example.test/api");
      expect(privateDomain.valid).toBe(false);
      expect(privateDomain.error).toContain("private/reserved IP");

      const domainRes = await validateSsrfTarget("https://public.example.test/api");
      expect(domainRes.valid).toBe(true);
      expect(domainRes.resolvedIp).toBe("93.184.216.34");
    });
  });

  describe("In-Process Sliding-Window Rate Limiter", () => {
    it("permits requests within quota and blocks when limit exceeded", () => {
      const testKey = `test_rl_${Date.now()}`;
      for (let i = 0; i < 5; i++) {
        const result = checkRateLimit(testKey, 5, 10000);
        expect(result.allowed).toBe(true);
      }
      const blocked = checkRateLimit(testKey, 5, 10000);
      expect(blocked.allowed).toBe(false);
      expect(blocked.remaining).toBe(0);
    });
  });
});

