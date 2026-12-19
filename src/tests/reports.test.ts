import { describe, it, expect, beforeAll } from "vitest";
import { BRAND } from "@/config/brand";
import { GET } from "@/app/api/reports/route";
import { prisma } from "@/lib/db/prisma";
import { createSignedSessionToken } from "@/lib/auth/sessionToken";
import { loadReportExportTargets } from "@/lib/repositories/systemRepository";
import { REPORT_LIMITS } from "@/lib/reports/reportScope";

describe("Dynamic Report Generation Engine", () => {
  let adminToken: string;

  beforeAll(async () => {
    adminToken = await createSignedSessionToken({ email: "auditor@veydris.io", role: "AUDITOR" });
    let prodTarget = await prisma.target.findFirst({ where: { url: "https://api.veydris.io" } });
    if (!prodTarget) {
      prodTarget = await prisma.target.create({
        data: {
          name: "Core Gateway API",
          url: "https://api.veydris.io",
          environment: "production",
          securityScore: 88,
          sslStatus: "Valid",
          vulnerabilities: {
            create: [
              {
                title: "Missing Content-Security-Policy (CSP)",
                severity: "HIGH",
                cvssScore: 7.2,
                status: "OPEN",
                affectedUrl: "https://api.veydris.io",
                description: "CSP header is missing.",
              },
            ],
          },
        },
      });
    }
  });
  it("generates real-time JSON report with dynamic compliance controls from database", async () => {
    const req = new Request("http://localhost:3000/api/reports?format=json", {
      headers: { cookie: `veydris_session=${adminToken}` },
    });
    const res = await GET(req);
    expect(res.status).toBe(200);

    const data = await res.json();
    console.log("[Dynamic Report Output] Platform:", data.platform);
    console.log("[Dynamic Report Output] Total Targets:", data.summary.totalTargets);
    console.log("[Dynamic Report Output] Total Vulnerabilities:", data.summary.totalVulnerabilities);
    expect(data.frameworks[0]?.complianceScore).toBeNull();
    expect(data.frameworks[1]?.complianceScore).toBeNull();

    expect(data.platform).toContain(BRAND.name);
    expect(data.summary.totalTargets).toBeGreaterThan(0);
    expect(data.frameworks.length).toBe(5);
    expect(data.frameworks.some((f: any) => f.id === "iso27001")).toBe(true);
    expect(data.frameworks.some((f: any) => f.id === "pci")).toBe(true);
    expect(data.frameworks.some((f: any) => f.id === "hipaa")).toBe(true);
    expect(data.targets.length).toBeGreaterThan(0);
    expect(data.codeQuality).toBeDefined();
    expect(data.codeQuality.qualityGatePassRate).toBe(data.codeQuality.totalAudits > 0 && data.codeQuality.passedGates + data.codeQuality.failedGates === data.codeQuality.totalAudits ? Math.round(data.codeQuality.passedGates / data.codeQuality.totalAudits * 100) : null);
    expect(data.evidenceBasis).toBe("UNVERIFIED_RECORDED_FINDINGS");
    expect(data.exportLimits).toEqual({ targets: 500, findings: 2000, codeAnalyses: 1000 });
    expect(data.scope.targetId).toBeNull();
    expect(res.headers.get("cache-control")).toBe("private, no-store");
    expect(data.summary.totalVulnerabilities).toBe(data.targets.reduce((total: number, target: { vulnerabilities: unknown[] }) => total + target.vulnerabilities.length, 0));
  });

  it("bounds finding records across targets and excludes another workspace", async () => {
    const workspaceId = `report-window-${crypto.randomUUID()}`;
    const outsideWorkspace = `${workspaceId}-outside`;
    const createTarget = (suffix: string, owner: string) => prisma.target.create({ data: {
      workspaceId: owner, name: `Report ${suffix}`, url: `https://${suffix}.example.test`,
    } });
    try {
      const first = await createTarget("first", workspaceId);
      const second = await createTarget("second", workspaceId);
      const outside = await createTarget("outside", outsideWorkspace);
      const records = Array.from({ length: REPORT_LIMITS.findings + 1 }, (_, index) => ({
        targetId: index % 2 === 0 ? first.id : second.id, title: `Window record ${index}`,
        description: "Isolated report test fixture", affectedUrl: "https://example.test", detectedAt: new Date(1000 + index),
      }));
      for (let start = 0; start < records.length; start += 100) {
        await prisma.vulnerability.createMany({ data: records.slice(start, start + 100) });
      }
      await prisma.vulnerability.create({ data: { targetId: outside.id, title: "Outside scope", description: "Fixture", affectedUrl: "https://outside.example.test" } });
      const result = await loadReportExportTargets(null, workspaceId);
      const findings = result.targets.flatMap(target => target.vulnerabilities);
      expect(result.targets).toHaveLength(2);
      expect(findings).toHaveLength(REPORT_LIMITS.findings);
      expect(result.truncation).toEqual({ targets: false, findings: true });
      expect(findings.some(finding => finding.title === "Outside scope")).toBe(false);
      expect(findings.some(finding => finding.title === "Window record 0")).toBe(false);
      const scoped = await loadReportExportTargets(first.id, workspaceId);
      expect(scoped.targets.map(target => target.id)).toEqual([first.id]);
      expect(scoped.truncation.findings).toBe(false);
      expect((await loadReportExportTargets(outside.id, workspaceId)).targets).toEqual([]);
    } finally {
      await prisma.target.deleteMany({ where: { workspaceId: { in: [workspaceId, outsideWorkspace] } } });
    }
  });

  it("generates real-time downloadable CSV stream from live database", async () => {
    const req = new Request("http://localhost:3000/api/reports?format=csv", {
      headers: { cookie: `veydris_session=${adminToken}` },
    });
    const res = await GET(req);
    expect(res.status).toBe(200);
    expect(res.headers.get("Content-Type")).toBe("text/csv");

    const csvText = await res.text();
    console.log("[CSV Output Preview - First 300 chars]:\n", csvText.slice(0, 300));

    expect(csvText).toContain("Target Name,Target URL,Vulnerability Title,Severity,CVSS Score,Status,Affected Endpoint");
    expect(csvText).toContain("Core Gateway API");
    expect(csvText).toContain("https://api.veydris.io");
  });

  it("generates standalone executive HTML compliance dossier with printable media styling", async () => {
    const req = new Request("http://localhost:3000/api/reports?format=html", {
      headers: { cookie: `veydris_session=${adminToken}` },
    });
    const res = await GET(req);
    expect(res.status).toBe(200);
    expect(res.headers.get("Content-Type")).toContain("text/html");

    const html = await res.text();
    expect(html).toContain("<!DOCTYPE html>");
    expect(html).toContain("Veydris Security &amp; Evidence Review");
    expect(html).toContain("@media print");
    expect(html).toContain("Framework review associations");
    expect(html).toContain("Recorded target inventory");
    expect(html).toContain("Evidence limitations");
    expect(html).not.toContain("Dossier Hash:");
    expect(html).not.toContain("Formal Compliance Dossier");
  });

  it("strictly HTML-escapes all dynamic fields to eliminate stored XSS vulnerabilities in generated dossiers", async () => {
    const { generateHtmlComplianceDossier } = await import("@/lib/reports/htmlReportGenerator");
    const maliciousPayload = {
      generatedAt: new Date().toISOString(),
      platform: "<script>alert('xss-platform')</script>",
      summary: { totalTargets: 1, totalVulnerabilities: 1, activeVulnerabilities: 1, resolvedVulnerabilities: 0 },
      frameworks: [],
      targets: [
        {
          id: "xss-t1",
          name: "<img src=x onerror=alert('xss-target')>",
          url: "https://evil.test/<script>alert(1)</script>",
          environment: "production",
          securityScore: 50,
          sslStatus: "Valid",
          lastScannedAt: null,
          vulnerabilities: [
            {
              title: "<svg/onload=alert('xss-vuln')>",
              severity: "CRITICAL",
              cveId: "CVE-2026-XSS",
              cvssScore: 9.9,
              status: "OPEN",
              affectedUrl: "https://evil.test/search?q=<script>alert('xss-url')</script>",
            },
          ],
        },
      ],
    };

    const rendered = generateHtmlComplianceDossier(maliciousPayload as any);
    expect(rendered).not.toContain("<script>alert('xss-platform')</script>");
    expect(rendered).toContain("&lt;script&gt;alert(&#039;xss-platform&#039;)&lt;/script&gt;");
    expect(rendered).not.toContain("<img src=x onerror=alert('xss-target')>");
    expect(rendered).toContain("&lt;img src=x onerror=alert(&#039;xss-target&#039;)&gt;");
    expect(rendered).not.toContain("<svg/onload=alert('xss-vuln')>");
    expect(rendered).toContain("&lt;svg/onload=alert(&#039;xss-vuln&#039;)&gt;");
  });

  it("generates standard OASIS SARIF v2.1.0 document for GitHub Code Scanning integration", async () => {
    const req = new Request("http://localhost:3000/api/reports?format=sarif", {
      headers: { cookie: `veydris_session=${adminToken}` },
    });
    const res = await GET(req);
    expect(res.status).toBe(200);
    expect(res.headers.get("Content-Type")).toContain("application/sarif+json");

    const sarif = await res.json();
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.$schema).toContain("sarif-schema-2.1.0.json");
    expect(sarif.runs.length).toBe(1);
    expect(sarif.runs[0].tool.driver.name).toBe(`${BRAND.name} Finding Record Export`);
    expect(sarif.runs[0].results.length).toBeGreaterThan(0);
    expect(sarif.runs[0].results[0].ruleId).toBeDefined();
    expect(sarif.runs[0].results[0].level).toMatch(/error|warning|note/);
    expect(sarif.runs[0].results[0].locations[0].physicalLocation.region).toBeUndefined();
    expect(sarif.runs[0].properties.truncation).toBeDefined();
  });
});
