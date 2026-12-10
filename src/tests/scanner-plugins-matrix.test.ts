import { describe, it, expect, vi, afterEach } from "vitest";
import { hasNestedQuantifier, parseNucleiStyleTemplate } from "@/lib/scanner/customRulesEngine";
import {
  auditSupplyChain,
  compareSemver,
  extractGoComponents,
  extractPypiComponents,
  parseSemverTuple,
} from "@/lib/scanner/sbomSupplyChainEngine";
import { extractDomain, enumerateSubdomains } from "@/lib/scanner/subdomainEnumerator";
import { parseCliArgs, runCli, formatSarifOutput } from "@/cli/index";

describe("Scanner Plugins, Custom Rules, SBOM Polyglot & CLI Matrix", () => {
  const originalFetch = global.fetch;

  afterEach(() => {
    global.fetch = originalFetch;
    vi.restoreAllMocks();
    vi.resetModules();
    vi.doUnmock("node:dns/promises");
  });

  it("rejects nested and chained ReDoS regexes while parsing Nuclei YAML/JSON templates cleanly", () => {
    expect(hasNestedQuantifier("(a+)+$")).toBe(true);
    expect(hasNestedQuantifier("((a*)+)")).toBe(true);
    expect(hasNestedQuantifier(".*.*.*secret")).toBe(true);
    expect(hasNestedQuantifier(".+.+.+")).toBe(true);
    expect(hasNestedQuantifier("^[a-z0-9_-]{3,32}$")).toBe(false);
    expect(hasNestedQuantifier("\\.\\*\\.\\*\\.\\*")).toBe(false);

    const jsonRule = parseNucleiStyleTemplate(
      JSON.stringify({
        id: "exposed-metrics",
        info: { name: "Prometheus Metrics", severity: "medium", description: "Open /metrics" },
        http: [{ matchers: [{ type: "word", words: ["go_gc_duration_seconds"] }] }],
      })
    );
    expect(jsonRule.name).toBe("Prometheus Metrics");
    expect(jsonRule.severity).toBe("MEDIUM");

    const yamlRule = parseNucleiStyleTemplate(`
id: debug-banner
info:
  name: Debug Header Exposed
  severity: high
http:
  - matchers:
      - type: word
        part: header
        words:
          - X-Debug-Token
`);
    expect(yamlRule.name).toBe("Debug Header Exposed");
    expect(yamlRule.severity).toBe("HIGH");
  });

  it("exercises DnsSecurityPlugin live SPF/DMARC checks (strong, weak ~all, missing, and error tolerance)", async () => {
    const resolveTxt = vi
      .fn()
      // Run 1: strong SPF -all + DMARC p=reject
      .mockResolvedValueOnce([["v=spf1 include:_spf.example.com -all"]])
      .mockResolvedValueOnce([["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"]])
      // Run 2: softfail ~all + weak p=none DMARC
      .mockResolvedValueOnce([["v=spf1 include:_spf.example.com ~all"]])
      .mockResolvedValueOnce([["v=DMARC1; p=none"]])
      // Run 3: missing SPF & DMARC
      .mockRejectedValueOnce(new Error("ENOTFOUND"))
      .mockRejectedValueOnce(new Error("ENOTFOUND"));

    vi.doMock("node:dns/promises", () => ({
      resolveTxt,
      resolve4: vi.fn().mockResolvedValue([]),
      resolveCname: vi.fn().mockResolvedValue([]),
    }));

    const { DnsSecurityPlugin } = await import("@/lib/scanner/plugins/dns");
    const plugin = new DnsSecurityPlugin();

    const r1 = await plugin.execute({ targetUrl: "https://example.com", mockMode: false });
    expect(r1.findings.length).toBe(0);

    const r2 = await plugin.execute({ targetUrl: "https://example.com", mockMode: false });
    expect(r2.findings.some((f) => f.title.includes("p=none"))).toBe(true);

    const r3 = await plugin.execute({ targetUrl: "https://no-dns.example.com", mockMode: false });
    expect(r3.findings.some((f) => f.title.includes("SPF") || f.title.includes("DMARC"))).toBe(true);
  });

  it("covers subdomain extraction edge cases (IPv6 bracket, ccTLDs) and enumerateSubdomains filtering", async () => {
    expect(extractDomain("[2001:db8::1]:8443")).toBe("2001:db8::1");
    expect(extractDomain("https://api.service.co.uk/v1")).toBe("service.co.uk");
    expect(extractDomain("not a url :// :::")).toBe("not a url :// :::");

    expect(await enumerateSubdomains("localhost")).toEqual([]);
    expect(await enumerateSubdomains("127.0.0.1")).toEqual([]);
    expect(await enumerateSubdomains("app.local")).toEqual([]);
  });

  it("audits polyglot manifests (PyPI, Go, npm) and semver comparators in sbomSupplyChainEngine", async () => {
    expect(parseSemverTuple("v1.2.3-beta.1")).toEqual([1, 2, 3]);
    expect(parseSemverTuple("invalid")).toBeNull();
    expect(compareSemver("1.2.0", "1.3.0")).toBeLessThan(0);
    expect(compareSemver("2.0.0", "1.9.9")).toBeGreaterThan(0);

    const pypi = extractPypiComponents("django==4.2.0\nrequests>=2.31.0\n# comment\n");
    expect(pypi.some((c) => c.name === "django" && c.version === "4.2.0")).toBe(true);

    const gomod = extractGoComponents(`
module example.com/app
go 1.22
require (
  github.com/gin-gonic/gin v1.9.0
)
`);
    expect(gomod.some((c) => c.name.includes("gin-gonic/gin"))).toBe(true);

    const sbomRes = await auditSupplyChain({
      ecosystem: "npm",
      manifestJson: {
        name: "polyglot-app",
        version: "2.0.0",
        dependencies: { lodash: "^4.17.20", axios: "0.21.1" },
      },
      liveOsvLookup: false,
    });
    expect(sbomRes.summary.totalVulnerabilities).toBeGreaterThan(0);
    expect(sbomRes.cyclonedxSbom.specVersion).toBe("1.5");
  });

  it("covers CLI help, version, SSL_AUDIT profile parsing, recover-admin validation, and SARIF output", async () => {
    const ver = await runCli(["--version"]);
    expect(ver.exitCode).toBe(0);

    const help = await runCli(["--help"]);
    expect(help.exitCode).toBe(0);
    expect(help.output).toContain("SSL_AUDIT");

    const parsed = parseCliArgs(["dast", "--target", "https://example.com", "--profile", "SSL_AUDIT"]);
    expect(parsed.profile).toBe("SSL_AUDIT");

    const badRecover = await runCli(["recover-admin"]);
    expect(badRecover.exitCode).toBe(1);

    const sarif = formatSarifOutput(
      [
        {
          id: "SEC-1",
          ruleId: "S100",
          title: "Eval usage",
          message: "Avoid eval",
          severity: "BLOCKER",
          category: "VULNERABILITY",
          filePath: "src/a.ts",
          line: 10,
          snippet: "eval(x)",
          remediation: "Remove eval",
          effortMin: 15,
        },
      ],
      "veydris"
    );
    expect(sarif.runs[0].results.length).toBe(1);
  });
});
