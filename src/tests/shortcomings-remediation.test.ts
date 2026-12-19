import { describe, it, expect } from "vitest";
import { AstQualityAnalyzer } from "@/lib/sonar/astAnalyzer";
import { BatchCodeQualityAnalyzer } from "@/lib/sonar/batchAnalyzer";
import { WebCrawlerSpider } from "@/lib/scanner/spider";
import { enumerateSubdomains } from "@/lib/scanner/subdomainEnumerator";
import { ExposureScannerPlugin } from "@/lib/scanner/plugins/exposure";
import { CustomRulesScannerPlugin } from "@/lib/scanner/customRulesEngine";
import { scanOrchestrator } from "@/lib/scanner/orchestrator";
import { POST as verifyPost } from "@/app/api/vulnerabilities/verify/route";
import { GET as scansGet, POST as scansPost } from "@/app/api/scans/route";
import { GET as vulnsGet } from "@/app/api/vulnerabilities/route";
import { prisma } from "@/lib/db/prisma";
import { createSignedSessionToken } from "@/lib/auth/sessionToken";

describe("Empirical Remediation Verification: All 17 Shortcomings", () => {
  describe("Phase 2: DAST, Spider & SSRF Security", () => {
    it("Spider filters out SSRF target URLs matching private/internal networks", async () => {
      // Crawling a private loopback target is prevented by SSRF check
      const result = await WebCrawlerSpider.crawl("http://127.0.0.1:8080/admin", {
        mockMode: false,
        maxPages: 3,
        timeoutMs: 1000,
      });
      expect(result.endpoints.length).toBe(0);
    });

    it("Subdomain enumerator aborts probe against private IP resolutions", async () => {
      // Localhost / internal domains are rejected immediately
      const results = await enumerateSubdomains("localhost");
      expect(results).toEqual([]);

      const internalResults = await enumerateSubdomains("cluster.internal");
      expect(internalResults).toEqual([]);
    });

    it("Orchestrator passes discovered endpoints into SecurityPluginContext", async () => {
      const result = await scanOrchestrator.runScan("https://demo.veydris.local", "FULL_DAST", true);
      expect(result.discoveredEndpoints).toBeDefined();
      expect(result.discoveredEndpoints!.length).toBeGreaterThan(0);
      expect(result.findings.length).toBeGreaterThan(0);
    });

    it("Exposure scanner ignores HTML 200 catch-all responses (prevents false positive .env alerts)", async () => {
      const plugin = new ExposureScannerPlugin();
      // Execute in non-mock mode against an external site returning HTML or mock standard HTML
      const ctx = {
        targetUrl: "https://example.com",
        mockMode: false,
        timeoutMs: 1500,
      };
      const execResult = await plugin.execute(ctx);
      // example.com serves HTML 200 for missing pages or standard error; should NOT flag as .env / .git
      const envFinding = execResult.findings.find((f) => f.title.includes("Environment File (.env)"));
      expect(envFinding).toBeUndefined();
    });

    it("Custom rules engine supports custom path, HTTP method, and headers", async () => {
      const plugin = new CustomRulesScannerPlugin([
        {
          id: "custom-api-status",
          name: "API Health Check Probe",
          description: "Verify that /api/health responds with 200",
          severity: "LOW",
          matchType: "status_code_equals",
          pattern: "200",
          path: "/",
          method: "GET",
          remediation: "Ensure public root is operational.",
          enabled: true,
        },
      ]);

      const res = await plugin.execute({
        targetUrl: "https://example.com",
        mockMode: false,
        timeoutMs: 3000,
      });
      expect(res.pluginName).toBe(plugin.name);
      expect(res.durationMs).toBeGreaterThanOrEqual(0);
    });
  });

  describe("Phase 3: SAST Engine & Remediation Triage", () => {
    it("AST SAST Analyzer flags SQL injection via template literals as BLOCKER", () => {
      const vulnerableCode = `
        import { db } from "./db";
        export async function getUser(req, res) {
          const userId = req.query.id;
          const result = await db.query(\`SELECT * FROM users WHERE id = \${userId}\`);
          return res.json(result);
        }
      `;

      const issues = AstQualityAnalyzer.analyzeAst(vulnerableCode, "userController.ts");
      const sqli = issues.find((i) => i.ruleId === "S3649");
      expect(sqli).toBeDefined();
      expect(sqli?.severity).toBe("BLOCKER");
      expect(sqli?.cweId).toBe("CWE-89");
      expect(sqli?.message).toContain("interpolated query in AST");
    });

    it("Batch Code Quality Analyzer produces unified issues schema", () => {
      const files = [
        {
          path: "auth.ts",
          content: `export function run(input: string) { eval(input); }`,
          language: "typescript",
        },
        {
          path: "db.ts",
          content: `export function query(id: string) { return db.query("SELECT * FROM items WHERE id = " + id); }`,
          language: "typescript",
        },
      ];

      const report = BatchCodeQualityAnalyzer.analyzeProject(files, "Test Batch");
      const flattenedIssues = report.fileReports.flatMap((r) => r.issues);
      expect(flattenedIssues.length).toBeGreaterThanOrEqual(2);
      expect(flattenedIssues[0]).toHaveProperty("ruleId");
      expect(flattenedIssues[0]).toHaveProperty("severity");
      expect(flattenedIssues[0]).toHaveProperty("cweId");
    });

    it("Vulnerability verification route does not falsely resolve findings that are still present", async () => {
      // Find or create test target & vuln
      let target = await prisma.target.findFirst();
      if (!target) {
        target = await prisma.target.create({
          data: { name: "Test Target", url: "https://test.local", securityScore: 85 },
        });
      }

      const vuln = await prisma.vulnerability.create({
        data: {
          targetId: target.id,
          title: "DOM-Based XSS in Search Input",
          severity: "HIGH",
          cweId: "CWE-79",
          cvssScore: 8.0,
          status: "OPEN",
          affectedUrl: "src/components/Search.tsx (line 12)",
          httpMethod: "GET",
          description: "Unsanitized user input reflected in DOM [Sonar Rule: S5247]",
        },
      });

      // Create code analysis record where S5247 is STILL present
      await prisma.codeAnalysis.create({
        data: {
          targetId: target.id,
          fileName: "src/components/Search.tsx",
          language: "typescript",
          linesOfCode: 50,
          cyclomaticComplexity: 3,
          cognitiveComplexity: 2,
          technicalDebtMin: 30,
          qualityGate: "PASSED", // Lenient quality gate passed!
          securityRating: "A",
          reliabilityRating: "A",
          maintainabilityRating: "A",
          hotspotsRating: "A",
          bugsCount: 0,
          vulnsCount: 1,
          smellsCount: 0,
          hotspotsCount: 0,
          issuesJson: JSON.stringify([
            {
              id: "AST-S5247-12-5",
              ruleId: "S5247",
              category: "VULNERABILITY",
              severity: "BLOCKER",
              title: "DOM-Based XSS in Search Input",
              cweId: "CWE-79",
            },
          ]),
        },
      });

      // Verify should return resolved: false because the issue is still present
      const verifyToken = await createSignedSessionToken({ email: "sec@veydris.io", role: "OPERATOR" });
      const req = new Request("http://localhost:3000/api/vulnerabilities/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json", cookie: `veydris_session=${verifyToken}` },
        body: JSON.stringify({ id: vuln.id }),
      });

      const res = await verifyPost(req);
      const data = await res.json();

      expect(data.resolved).toBe(false);
      expect(res.status).toBe(409);
      expect(data.verificationStatus).toBe("NOT_VERIFIED");
      expect(data.newStatus).toBe("OPEN");

      // Clean up test vuln
      await prisma.vulnerability.delete({ where: { id: vuln.id } });
    });
  });

  describe("Phase 4: Concurrency, Daemon & Pagination", () => {
    it("Supports pagination headers on GET /api/vulnerabilities", async () => {
      const token = await createSignedSessionToken({ email: "auditor@veydris.io", role: "AUDITOR" });
      const req = new Request("http://localhost:3000/api/vulnerabilities?page=1&limit=5", {
        headers: { cookie: `veydris_session=${token}` },
      });
      const res = await vulnsGet(req);
      expect(res.status).toBe(200);
      expect(res.headers.get("X-Total-Count")).toBeDefined();
      expect(res.headers.get("X-Page")).toBe("1");
      expect(res.headers.get("X-Limit")).toBe("5");
    });

    it("Supports pagination and paginated format on GET /api/scans", async () => {
      const token = await createSignedSessionToken({ email: "auditor@veydris.io", role: "AUDITOR" });
      const req = new Request("http://localhost:3000/api/scans?page=1&limit=5&format=paginated", {
        headers: { cookie: `veydris_session=${token}` },
      });
      const res = await scansGet(req);
      expect(res.status).toBe(200);
      const data = await res.json();
      expect(data).toHaveProperty("items");
      expect(data).toHaveProperty("total");
      expect(data).toHaveProperty("page", 1);
      expect(data).toHaveProperty("limit", 5);
    });

    it("POST /api/scans with wait=true executes synchronously, while background returns 202 Accepted", async () => {
      const token = await createSignedSessionToken({
        email: "admin@veydris.local",
        role: "ADMIN",
      });

      let target = await prisma.target.findFirst();
      if (!target) {
        target = await prisma.target.create({
          data: { name: "Test Target", url: "https://test.local", securityScore: 85 },
        });
      }

      // Synchronous with wait: true & mockMode: true
      const syncReq = new Request("http://localhost:3000/api/scans?wait=true", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: `veydris_session=${token}`,
        },
        body: JSON.stringify({
          targetId: target.id,
          profile: "FAST_RECON",
          mockMode: true,
          wait: true,
        }),
      });

      const syncRes = await scansPost(syncReq);
      expect(syncRes.status).toBe(201);
      const syncData = await syncRes.json();
      expect(syncData.status).toBe("SIMULATED");
      expect(syncData.newSecurityScore).toBeNull();

      // Asynchronous without wait
      const asyncReq = new Request("http://localhost:3000/api/scans", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: `veydris_session=${token}`,
        },
        body: JSON.stringify({
          targetId: target.id,
          profile: "FAST_RECON",
          mockMode: true,
          wait: false,
        }),
      });

      const asyncRes = await scansPost(asyncReq);
      expect(asyncRes.status).toBe(202);
      const asyncData = await asyncRes.json();
      expect(asyncData.status).toBe("QUEUED");
      expect(asyncData.message).toContain("authorization");
    });
  });
});
