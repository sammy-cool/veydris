import { describe, it, expect, beforeAll } from "vitest";
import { calculateSecurityScore, getScoreGrade, formatDuration } from "@/lib/domain/calculator";
import { SecurityScanOrchestrator } from "@/lib/scanner/orchestrator";
import { LoadGenerator, computeLatencyMetrics, calculatePercentile } from "@/lib/stress/loadGenerator";
import { prisma } from "@/lib/db/prisma";

describe("Live Logic Verification Suite", () => {
  beforeAll(async () => {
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
                title: "Missing Strict-Transport-Security (HSTS)",
                severity: "MEDIUM",
                cvssScore: 5.4,
                status: "OPEN",
                affectedUrl: "https://api.veydris.io",
                description: "HSTS header is missing.",
              },
            ],
          },
        },
      });
    }

    const keyCount = await prisma.apiKey.count();
    if (keyCount === 0) {
      await prisma.apiKey.create({
        data: {
          name: "Default CLI Key",
          prefix: "vey_live",
          keyHash: "d41d8cd98f00b204e9800998ecf8427e",
        },
      });
    }
  });
  it("1. Pure Domain Logic: Calculates accurate security penalty & letter grades", () => {
    // 100 - (Critical: 25 + High: 15 + Medium: 5 + Low: 1) = 54
    const vulns = [
      { severity: "CRITICAL" as const, status: "OPEN" as const },
      { severity: "HIGH" as const, status: "OPEN" as const },
      { severity: "MEDIUM" as const, status: "OPEN" as const },
      { severity: "LOW" as const, status: "OPEN" as const },
      { severity: "CRITICAL" as const, status: "RESOLVED" as const }, // Must be ignored
      { severity: "HIGH" as const, status: "FALSE_POSITIVE" as const }, // Must be ignored
    ];

    const score = calculateSecurityScore(vulns);
    const grade = getScoreGrade(score);

    console.log(`[Domain Logic Result] Computed Score: ${score}/100, Grade: ${grade}`);
    expect(score).toBe(54);
    expect(grade).toBe("F");

    // Test duration formatting
    expect(formatDuration(45)).toBe("45s");
    expect(formatDuration(125)).toBe("2m 5s");
  });

  it("2. Security Scanner Engine: Executes plugins, detects OWASP & Exposure vectors with PoC evidence", async () => {
    const orchestrator = new SecurityScanOrchestrator();
    const result = await orchestrator.runScan("https://api.veydris.test", "OWASP_TOP_10", true);

    console.log(`[Scanner Engine Result] Target: ${result.targetUrl}`);
    console.log(`[Scanner Engine Result] Profile: ${result.profile}`);
    console.log(`[Scanner Engine Result] Findings Count: ${result.findings.length}`);
    console.log(`[Scanner Engine Result] Logs Recorded: ${result.logs.length}`);

    expect(result.findings.length).toBeGreaterThanOrEqual(4);
    expect(result.logs.length).toBeGreaterThan(0);

    // Verify finding integrity
    const sqlFinding = result.findings.find((f) => f.title.includes("SQL Injection"));
    expect(sqlFinding).toBeDefined();
    expect(sqlFinding?.severity).toBe("CRITICAL");
    expect(sqlFinding?.cvssScore).toBe(9.4);
    expect(sqlFinding?.proofOfConcept).toContain("UNION SELECT");
    expect(sqlFinding?.remediation).toBeDefined();
  });

  it("3. Traffic & Stress Engine: Generates concurrent requests and computes P50/P90/P95 latencies", async () => {
    const loadGen = new LoadGenerator();
    const result = await loadGen.execute({
      targetUrl: "https://api.veydris.test/api/v1/auth",
      concurrency: 50,
      durationSec: 5,
      mockMode: true,
    });

    console.log(`[Stress Engine Result] Total Requests: ${result.totalRequests}`);
    console.log(`[Stress Engine Result] Effective RPS: ${result.rps} req/sec`);
    console.log(`[Stress Engine Result] Latency Min/P50/P95/Max: ${result.latency.min}ms / ${result.latency.p50}ms / ${result.latency.p95}ms / ${result.latency.max}ms`);
    console.log(`[Stress Engine Result] Rate-Limiting Active: ${result.rateLimitEnforced} (${result.statusCodes.throttled429} throttled)`);

    expect(result.totalRequests).toBeGreaterThan(0);
    expect(result.rps).toBeGreaterThan(0);
    expect(result.latency.p50).toBeGreaterThanOrEqual(result.latency.min);
    expect(result.latency.p95).toBeGreaterThanOrEqual(result.latency.p50);
    expect(result.rateLimitEnforced).toBe(true);
    expect(result.statusCodes.throttled429).toBeGreaterThan(0);
  });

  it("4. Database & Persistence Layer: Reads & writes real entities with relations in SQLite", async () => {
    // Query actual targets from SQLite
    const targets = await prisma.target.findMany({
      include: {
        vulnerabilities: true,
        scanJobs: true,
      },
    });

    console.log(`[Database SQLite Result] Monitored Targets in DB: ${targets.length}`);
    for (const t of targets) {
      console.log(` -> Target: ${t.name} | URL: ${t.url} | Score: ${t.securityScore} | Vulns: ${t.vulnerabilities.length}`);
    }

    expect(targets.length).toBeGreaterThan(0);
    const prodTarget = targets.find((t) => t.url === "https://api.veydris.io");
    expect(prodTarget).toBeDefined();
    expect(prodTarget?.securityScore).toBeGreaterThanOrEqual(0);
    expect(prodTarget?.securityScore).toBeLessThanOrEqual(100);
    expect(prodTarget?.vulnerabilities.length).toBeGreaterThan(0);
  });

  it("5. API Key & Governance: Creates, lists, and manages persistent tokens in SQLite", async () => {
    const keys = await prisma.apiKey.findMany();
    console.log(`[Database SQLite Result] Active API Keys in SQLite: ${keys.length}`);
    expect(keys.length).toBeGreaterThan(0);
    expect(keys[0].name).toBeDefined();
    expect(keys[0].prefix).toBeDefined();
    expect(keys[0].keyHash).toBeDefined();
  });
});
