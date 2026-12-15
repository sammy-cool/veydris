import { describe, it, expect, vi, beforeEach } from "vitest";
import { SonarQubeClient } from "@/lib/sonar/sonarClient";
import { prisma } from "@/lib/db/prisma";

// HTTP is mocked below; DNS must be deterministic without bypassing SSRF.
vi.mock("node:dns/promises", async (importOriginal) => ({
  ...await importOriginal<typeof import("node:dns/promises")>(),
  lookup: vi.fn(async (hostname: string) => {
    if (hostname === "sonar.example.test") {
      return [{ address: "93.184.216.34", family: 4 }];
    }
    throw new Error(`No DNS fixture for ${hostname}`);
  }),
}));

describe("SonarQube Remote Client & Enterprise Integration", () => {
  let targetId: string;

  beforeEach(async () => {
    // Ensure at least one target exists in DB
    const existing = await prisma.target.findFirst();
    if (existing) {
      targetId = existing.id;
    } else {
      const created = await prisma.target.create({
        data: {
          name: "Sonar Integration Target",
          url: "https://sonar.example.com",
          environment: "production",
          securityScore: 85,
        },
      });
      targetId = created.id;
    }
  });

  it("blocks private loopback and link-local addresses via SSRF validation", async () => {
    const res = await SonarQubeClient.testConnection("http://127.0.0.1:9000", "dummy-token");
    expect(res.success).toBe(false);
    expect(res.error).toContain("SSRF Security Violation");
  });

  it("successfully tests connection and retrieves server status from remote SonarQube instance", async () => {
    const originalFetch = global.fetch;
    global.fetch = vi.fn().mockImplementation(async (url: string) => {
      if (url.includes("/api/authentication/validate")) {
        return { ok: true, json: async () => ({ valid: true }) } as any;
      }
      if (url.includes("/api/system/status")) {
        return { ok: true, json: async () => ({ version: "10.4.0", status: "UP" }) } as any;
      }
      return { ok: false, status: 404 } as any;
    });

    try {
      const res = await SonarQubeClient.testConnection("https://sonar.example.test", "my-valid-token");
      expect(res.success).toBe(true);
      expect(res.serverVersion).toBe("10.4.0");
      expect(res.status).toBe("UP");
    } finally {
      global.fetch = originalFetch;
    }
  });

  it("handles authentication failure when Sonar returns 401 Unauthorized", async () => {
    const originalFetch = global.fetch;
    global.fetch = vi.fn().mockImplementation(async (url: string) => {
      if (url.includes("/api/authentication/validate")) {
        return { ok: true, json: async () => ({ valid: false }) } as any;
      }
      return { ok: false, status: 401 } as any;
    });

    try {
      const res = await SonarQubeClient.testConnection("https://sonar.example.test", "invalid-token");
      expect(res.success).toBe(false);
      expect(res.error).toContain("Invalid SonarQube authentication token");
    } finally {
      global.fetch = originalFetch;
    }
  });

  it("fetches component measures and parses metrics correctly", async () => {
    const originalFetch = global.fetch;
    global.fetch = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        component: {
          key: "my-project",
          measures: [
            { metric: "alert_status", value: "OK" },
            { metric: "bugs", value: "0" },
            { metric: "vulnerabilities", value: "1" },
            { metric: "code_smells", value: "5" },
            { metric: "security_rating", value: "1.0" },
            { metric: "reliability_rating", value: "1.0" },
            { metric: "sqale_rating", value: "1.0" },
            { metric: "ncloc", value: "1500" },
          ],
        },
      }),
    } as any);

    try {
      const measures = await SonarQubeClient.fetchMeasures("https://sonar.example.test", "token", "my-project");
      expect(measures.get("alert_status")).toBe("OK");
      expect(measures.get("bugs")).toBe("0");
      expect(measures.get("vulnerabilities")).toBe("1");
      expect(measures.get("ncloc")).toBe("1500");
    } finally {
      global.fetch = originalFetch;
    }
  });

  it("syncs remote project measures into SQLite target codeAnalysis record", async () => {
    const originalFetch = global.fetch;
    global.fetch = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        component: {
          key: "enterprise-api",
          measures: [
            { metric: "alert_status", value: "OK" },
            { metric: "bugs", value: "2" },
            { metric: "vulnerabilities", value: "0" },
            { metric: "code_smells", value: "3" },
            { metric: "security_hotspots", value: "0" },
            { metric: "sqale_index", value: "45" },
            { metric: "security_rating", value: "1.0" },
            { metric: "reliability_rating", value: "2.0" },
            { metric: "sqale_rating", value: "1.0" },
            { metric: "ncloc", value: "4200" },
          ],
        },
      }),
    } as any);

    try {
      const syncResult = await SonarQubeClient.syncProjectToTarget(
        "https://sonar.example.test",
        "sonar-secret",
        "enterprise-api",
        targetId
      );

      expect(syncResult.success).toBe(true);
      expect(syncResult.qualityGate).toBe("PASSED");
      expect(syncResult.measures.linesOfCode).toBe(4200);
      expect(syncResult.analysisId).toBeDefined();

      // Verify persisted record in SQLite
      const analysis = await prisma.codeAnalysis.findUnique({
        where: { id: syncResult.analysisId },
      });
      expect(analysis).toBeDefined();
      expect(analysis?.qualityGate).toBe("PASSED");
      expect(analysis?.bugsCount).toBe(2);
      expect(analysis?.securityRating).toBe("A");
      expect(analysis?.reliabilityRating).toBe("B");
    } finally {
      global.fetch = originalFetch;
    }
  });
});
