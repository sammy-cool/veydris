import { describe, it, expect } from "vitest";
import { CodeQualityAnalyzer } from "@/lib/sonar/codeQualityAnalyzer";
import { BatchCodeQualityAnalyzer } from "@/lib/sonar/batchAnalyzer";
import { SonarQubeClient } from "@/lib/sonar/sonarClient";
import { SarifExporter } from "@/lib/sonar/sarifExporter";

describe("SonarQube SAST & Code Quality Engine Suite", () => {
  it("detects SQL injection and hardcoded credentials in vulnerable code", () => {
    const code = `
      const API_KEY = "AKIAIOSFODNN7EXAMPLE";
      function getUser(id) {
        const query = "SELECT * FROM users WHERE id = '" + id + "'";
        return db.query(query);
      }
    `;

    const report = CodeQualityAnalyzer.analyzeCode(code, "userService.ts", "typescript");

    expect(report.counts.vulnerabilities).toBeGreaterThan(0);
    expect(report.counts.securityHotspots).toBeGreaterThan(0);
    expect(report.qualityGate).toBe("FAILED");
    expect(report.ratings.security).not.toBe("A");

    const sqlVuln = report.issues.find((i) => i.ruleId === "S3649");
    expect(sqlVuln).toBeDefined();
    expect(sqlVuln?.cweId).toBe("CWE-89");
    expect(sqlVuln?.severity).toBe("BLOCKER");

    const secretHotspot = report.issues.find((i) => i.ruleId === "S2068");
    expect(secretHotspot).toBeDefined();
    expect(secretHotspot?.cweId).toBe("CWE-798");
  });

  it("detects SSRF and command injection vulnerabilities", () => {
    const code = `
      const child_process = require('child_process');
      const axios = require('axios');

      async function trigger(req) {
        const url = req.query.url;
        await axios.get(url);
        child_process.execSync("rm -rf " + req.body.dir);
      }
    `;

    const report = CodeQualityAnalyzer.analyzeCode(code, "trigger.js", "javascript");

    const ssrf = report.issues.find((i) => i.ruleId === "S5144");
    expect(ssrf).toBeDefined();
    expect(ssrf?.cweId).toBe("CWE-918");

    const cmdInj = report.issues.find((i) => i.ruleId === "S4721");
    expect(cmdInj).toBeDefined();
    expect(cmdInj?.cweId).toBe("CWE-78");
  });

  it("detects weak cryptographic hashing and insecure PRNG", () => {
    const code = `
      import crypto from 'crypto';
      function makeToken() {
        const rand = Math.random();
        return crypto.createHash('md5').update(String(rand)).digest('hex');
      }
    `;

    const report = CodeQualityAnalyzer.analyzeCode(code, "cryptoUtil.ts", "typescript");

    const weakHash = report.issues.find((i) => i.ruleId === "S4790");
    expect(weakHash).toBeDefined();
    expect(weakHash?.cweId).toBe("CWE-327");

    const mathRand = report.issues.find((i) => i.ruleId === "S2245");
    expect(mathRand).toBeDefined();
    expect(mathRand?.cweId).toBe("CWE-330");
  });

  it("passes Quality Gate for clean code without vulnerabilities", () => {
    const cleanCode = `
      import crypto from 'crypto';

      export class CleanService {
        private readonly id: string;

        constructor(id: string) {
          this.id = id;
        }

        public generateToken(): string {
          return crypto.randomBytes(32).toString('hex');
        }

        public async querySafe(userId: string) {
          return db.query('SELECT * FROM users WHERE id = $1', [userId]);
        }
      }
    `;

    const report = CodeQualityAnalyzer.analyzeCode(cleanCode, "cleanService.ts", "typescript");

    expect(report.counts.vulnerabilities).toBe(0);
    expect(report.counts.bugs).toBe(0);
    expect(report.ratings.security).toBe("A");
    expect(report.ratings.reliability).toBe("A");
    expect(report.ratings.maintainability).toBe("A");
    expect(report.qualityGate).toBe("PASSED");
    expect(report.qualityGateConditions.every((c) => c.passed)).toBe(true);
  });

  it("accurately calculates Cyclomatic Complexity, LOC, and Technical Debt", () => {
    const branchyCode = `
      // Sample complex calculation
      /* Block comment line 1
         Block comment line 2 */

      function evaluateScore(a, b, c) {
        if (a > 10) {
          if (b && c) {
            return 1;
          } else if (b || c) {
            return 2;
          }
        } else {
          for (let i = 0; i < 5; i++) {
            while (a < b) {
              a++;
            }
          }
        }
        return 0;
      }
    `;

    const report = CodeQualityAnalyzer.analyzeCode(branchyCode, "calc.js", "javascript");

    // Must count lines accurately
    expect(report.linesOfCode).toBeGreaterThan(5);
    expect(report.commentLines).toBeGreaterThanOrEqual(3);

    // Cyclomatic complexity: base 1 + if(1) + if(1) + &&(1) + else-if(1) + ||(1) + for(1) + while(1) >= 8
    expect(report.cyclomaticComplexity).toBeGreaterThanOrEqual(7);
    expect(report.cognitiveComplexity).toBeGreaterThan(0);
    expect(typeof report.technicalDebtMin).toBe("number");
  });

  it("executes multi-file batch SAST analysis and aggregates repository metrics", () => {
    const files = [
      {
        path: "src/auth.ts",
        content: `
          export function login(user) {
            const token = Math.random().toString();
            return { token };
          }
        `,
        language: "typescript",
      },
      {
        path: "src/safe.ts",
        content: `
          export class Vault {
            public getStatus() {
              return "ACTIVE";
            }
          }
        `,
        language: "typescript",
      },
    ];

    const batchReport = BatchCodeQualityAnalyzer.analyzeProject(files, "Test Microservices");

    expect(batchReport.totalFiles).toBe(2);
    expect(batchReport.totalLinesOfCode).toBeGreaterThan(0);
    expect(batchReport.fileReports.length).toBe(2);
    expect(batchReport.projectName).toBe("Test Microservices");
    expect(typeof batchReport.averageCyclomaticComplexity).toBe("number");
  });

  it("handles remote Sonar server connection testing gracefully", async () => {
    // Testing against an unreachable local port should return handled failure, never throw
    const res = await SonarQubeClient.testConnection("http://127.0.0.1:59999", "fake-token");
    expect(res.success).toBe(false);
    expect(typeof res.error).toBe("string");
  });

  it("promotes detected SAST vulnerability to main vulnerability backlog in SQLite", async () => {
    const { POST: createVuln } = await import("@/app/api/vulnerabilities/route");
    const { prisma } = await import("@/lib/db/prisma");
    const { createSignedSessionToken } = await import("@/lib/auth/sessionToken");
    const token = await createSignedSessionToken({ email: "sec@veydris.io", role: "OPERATOR" });

    let target = await prisma.target.findFirst();
    if (!target) {
      target = await prisma.target.create({
        data: {
          name: "Core Gateway API",
          url: "https://api.veydris.io",
          environment: "production",
          securityScore: 85,
        },
      });
    }
    expect(target).toBeDefined();

    const req = new Request("http://localhost:3000/api/vulnerabilities", {
      method: "POST",
      headers: { "Content-Type": "application/json", cookie: `veydris_session=${token}` },
      body: JSON.stringify({
        targetId: target!.id,
        title: "SAST Detected: SQL Injection in AuthService",
        severity: "CRITICAL",
        cweId: "CWE-89",
        cvssScore: 9.8,
        affectedUrl: "src/auth/service.ts",
        description: "Unsanitized user variable detected inside raw SQL string. [Sonar Rule: S3649]",
        proofOfConcept: "const q = 'SELECT * FROM users WHERE id = ' + req.body.id;",
        remediation: "Use parameterized queries or ORM prepared statements.",
      }),
    });

    const res = await createVuln(req);
    expect(res.status).toBe(201);
    const data = await res.json();
    expect(data.id).toBeDefined();
    expect(data.title).toContain("SAST Detected: SQL Injection");
    expect(data.status).toBe("OPEN");
    expect(data.cweId).toBe("CWE-89");

    // Clean up created test vuln
    await prisma.vulnerability.delete({ where: { id: data.id } });
  });

  it("exports analysis reports to OASIS SARIF v2.1.0 standard schema", () => {
    const code = `
      function test(req) {
        const q = "SELECT * FROM t WHERE id = " + req.body.id;
        return q;
      }
    `;
    const report = CodeQualityAnalyzer.analyzeCode(code, "test.ts", "typescript");
    const sarif = SarifExporter.exportToSarif(report);

    expect(sarif.version).toBe("2.1.0");
    expect(sarif.$schema).toContain("sarif-schema-2.1.0.json");
    expect(sarif.runs.length).toBe(1);
    expect(sarif.runs[0].tool.driver.name).toBe("Veydris SAST & Code Quality Engine");
    expect(sarif.runs[0].results.length).toBeGreaterThan(0);

    const firstResult = sarif.runs[0].results[0];
    expect(firstResult.ruleId).toBe("S3649");
    expect(firstResult.level).toBe("error");
    expect(firstResult.locations[0].physicalLocation.artifactLocation.uri).toBe("test.ts");
    expect(firstResult.locations[0].physicalLocation.region.startLine).toBe(3);
  });

  it("exports analysis reports to SonarQube Generic Issues Import JSON format", () => {
    const code = `
      function test(req) {
        const q = "SELECT * FROM t WHERE id = " + req.body.id;
        return q;
      }
    `;
    const report = CodeQualityAnalyzer.analyzeCode(code, "test.ts", "typescript");
    const genericIssues = SarifExporter.exportToSonarGenericIssues(report);

    expect(Array.isArray(genericIssues.issues)).toBe(true);
    expect(genericIssues.issues.length).toBeGreaterThan(0);

    const issue = genericIssues.issues[0];
    expect(issue.engineId).toBe("veydris-sast");
    expect(issue.ruleId).toBe("S3649");
    expect(issue.type).toBe("VULNERABILITY");
    expect(issue.severity).toBe("BLOCKER");
    expect(issue.primaryLocation.filePath).toBe("test.ts");
    expect(issue.primaryLocation.textRange?.startLine).toBe(3);
  });

  it("detects extended CWE Top 25 rules (Insecure Deserialization, XXE, Open Redirect, and Insecure JWT)", () => {
    const code = `
      import yaml from 'js-yaml';
      import jwt from 'jsonwebtoken';

      export function handleRequest(req, res) {
        // Insecure deserialization (S5135)
        const doc = yaml.load(req.body.yamlString);

        // Open redirect (S5146)
        res.redirect(req.query.dest);

        // JWT none algorithm (S5659)
        jwt.verify(req.headers.token, "secret", { algorithms: ["none"] });

        // Information disclosure in error response (S4507)
        try {
          doWork();
        } catch (err) {
          res.status(500).json({ error: err.message, stack: err.stack });
        }
      }
    `;

    const report = CodeQualityAnalyzer.analyzeCode(code, "requestHandler.ts", "typescript");

    const deserializationIssue = report.issues.find((i) => i.ruleId === "S5135");
    expect(deserializationIssue).toBeDefined();
    expect(deserializationIssue?.cweId).toBe("CWE-502");

    const redirectIssue = report.issues.find((i) => i.ruleId === "S5146");
    expect(redirectIssue).toBeDefined();
    expect(redirectIssue?.cweId).toBe("CWE-601");

    const jwtIssue = report.issues.find((i) => i.ruleId === "S5659");
    expect(jwtIssue).toBeDefined();
    expect(jwtIssue?.cweId).toBe("CWE-327");

    const infoLeakIssue = report.issues.find((i) => i.ruleId === "S4507");
    expect(infoLeakIssue).toBeDefined();
    expect(infoLeakIssue?.cweId).toBe("CWE-209");
  });

  it("keeps SAST finding verification paused", async () => {
    const { POST: verifyVuln } = await import("@/app/api/vulnerabilities/verify/route");
    const { prisma } = await import("@/lib/db/prisma");
    const { createSignedSessionToken } = await import("@/lib/auth/sessionToken");
    const token = await createSignedSessionToken({ email: "sec@veydris.io", role: "OPERATOR" });

    let target = await prisma.target.findFirst();
    if (!target) {
      target = await prisma.target.create({
        data: {
          name: "Core Gateway API",
          url: "https://api.veydris.io",
          environment: "production",
          securityScore: 85,
        },
      });
    }
    expect(target).toBeDefined();

    // Create a temporary SAST finding in DB
    const vuln = await prisma.vulnerability.create({
      data: {
        targetId: target!.id,
        title: "SAST Code Finding: SQL Injection in authController",
        severity: "CRITICAL",
        cvssScore: 9.0,
        status: "OPEN",
        affectedUrl: "src/authController.ts (line 42)",
        description: "Concatenated parameter detected. [Sonar Rule: S3649]",
        httpMethod: "GET",
      },
    });

    const verifyReq = new Request("http://localhost:3000/api/vulnerabilities/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json", cookie: `veydris_session=${token}` },
      body: JSON.stringify({ id: vuln.id }),
    });

    const verifyRes = await verifyVuln(verifyReq);
    expect(verifyRes.status).toBe(409);
    const data = await verifyRes.json();
    expect(data.vulnerabilityId).toBe(vuln.id);
    expect(typeof data.message).toBe("string");
    expect(data.verificationStatus).toBe("NOT_VERIFIED");
    expect(data.resolved).toBe(false);

    // Clean up
    await prisma.vulnerability.delete({ where: { id: vuln.id } });
  });
});
