import { describe, it, expect } from "vitest";
import { WebCrawlerSpider } from "@/lib/scanner/spider";
import { calculateCvssV3BaseScore, generateCvssVectorForFinding } from "@/lib/domain/calculator";
import { parseNucleiStyleTemplate, CustomRulesScannerPlugin } from "@/lib/scanner/customRulesEngine";

describe("Phase 2: In-Process Web Crawler & Endpoint Spider", () => {
  it("crawls target and discovers internal routes and HTML forms in mock mode", async () => {
    const result = await WebCrawlerSpider.crawl("https://api.veydris.test", { mockMode: true });

    expect(result.totalDiscovered).toBeGreaterThan(0);
    expect(result.endpoints.some((e) => e.url.includes("/api/v1/search"))).toBe(true);
    expect(result.formsFound).toBe(2);
    expect(result.endpoints.some((e) => e.method === "POST")).toBe(true);
  });
});

describe("Phase 2: Official FIRST.org CVSS v3.1 Vector String Calculator", () => {
  it("calculates exact CVSS v3.1 base score according to specification math", () => {
    // Critical SQL Injection
    const sqliScore = calculateCvssV3BaseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H");
    expect(sqliScore).toBe(9.8);

    // High Scope Changed Reflected XSS
    const xssScore = calculateCvssV3BaseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:N/A:N");
    expect(xssScore).toBe(7.4);

    // Medium DMARC email spoofing
    const dmarcScore = calculateCvssV3BaseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N");
    expect(dmarcScore).toBe(4.3);

    // Low complexity local
    const lowScore = calculateCvssV3BaseScore("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N");
    expect(lowScore).toBe(1.8);
  });

  it("generates appropriate standard CVSS vector strings for finding severity", () => {
    const critVec = generateCvssVectorForFinding("CRITICAL", "Remote Code Execution");
    expect(critVec).toContain("AV:N");
    expect(critVec).toContain("C:H/I:H/A:H");

    const highVec = generateCvssVectorForFinding("HIGH", "Reflected XSS");
    expect(highVec).toContain("UI:R");

    const medVec = generateCvssVectorForFinding("MEDIUM", "Missing DMARC Record");
    expect(medVec).toContain("UI:R");
  });
});

describe("Phase 2: Nuclei-Compatible Template & Regex Rule Parser", () => {
  it("parses Nuclei-style JSON vulnerability template", () => {
    const jsonTemplate = JSON.stringify({
      id: "exposed-phpinfo",
      info: {
        name: "PHPInfo Exposure",
        severity: "critical",
        remediation: "Remove phpinfo() scripts from production web root",
      },
      matchers: [
        {
          type: "word",
          words: ["PHP Version", "Configuration File"],
        },
      ],
    });

    const rule = parseNucleiStyleTemplate(jsonTemplate);
    expect(rule.id).toBe("exposed-phpinfo");
    expect(rule.severity).toBe("CRITICAL");
    expect(rule.pattern).toBe("PHP Version");
    expect(rule.matchType).toBe("body_contains");
  });

  it("parses Nuclei-style YAML template format", () => {
    const yamlTemplate = `
      id: env-file-exposed
      name: Environment Variables Exposed
      severity: critical
      description: Detects exposed dotenv credential files
      words: ["DATABASE_URL="]
    `;

    const rule = parseNucleiStyleTemplate(yamlTemplate);
    expect(rule.id).toBe("env-file-exposed");
    expect(rule.name).toBe("Environment Variables Exposed");
    expect(rule.severity).toBe("CRITICAL");
    expect(rule.pattern).toBe("DATABASE_URL=");
  });

  it("executes custom rules scanner with regex matching", async () => {
    const plugin = new CustomRulesScannerPlugin([
      {
        id: "test-regex-rule",
        name: "Test Regex Rule",
        description: "Test description",
        severity: "HIGH",
        matchType: "regex",
        pattern: "vyd-[a-z0-9]+",
        remediation: "Test remediation",
        enabled: true,
      },
    ]);

    const res = await plugin.execute({
      targetUrl: "https://api.veydris.test",
      mockMode: true,
    });

    expect(res.pluginName).toBe("Custom Enterprise Rules Scanner");
    expect(res.findings.length).toBeGreaterThan(0);
  });
});
