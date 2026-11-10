import { describe, it, expect } from "vitest";
import { GET, POST } from "@/app/api/backup/route";

describe("Database Backup & Disaster Recovery Engine", () => {
  it("exports complete disaster recovery JSON bundle with SHA-256 checksum", async () => {
    const req = new Request("http://localhost:3000/api/backup");
    const res = await GET(req);
    expect(res.status).toBe(200);
    expect(res.headers.get("Content-Type")).toContain("application/json");
    expect(res.headers.get("X-Backup-Checksum")).toBeDefined();

    const bundle = await res.json();
    expect(bundle.platform).toBe("Veydris Security Operations");
    expect(bundle.schemaVersion).toBe(2);
    expect(bundle.checksum).toBeDefined();
    expect(bundle.counts).toBeDefined();
    expect(bundle.counts.targets).toBeGreaterThan(0);
    expect(bundle.data).toBeDefined();
    expect(Array.isArray(bundle.data.targets)).toBe(true);
    expect(Array.isArray(bundle.data.vulnerabilities)).toBe(true);
  });

  it("validates backup bundle structure and schemaVersion on POST", async () => {
    const validPayload = {
      platform: "Veydris Security Operations",
      schemaVersion: 2,
      counts: { targets: 1 },
      data: { targets: [] },
    };

    const req = new Request("http://localhost:3000/api/backup", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(validPayload),
    });

    const res = await POST(req);
    expect(res.status).toBe(200);
    const data = await res.json();
    expect(data.success).toBe(true);
    expect(data.message).toContain("validated successfully");
  });

  it("rejects malformed backup bundle missing data field", async () => {
    const invalidPayload = { platform: "Unknown" };

    const req = new Request("http://localhost:3000/api/backup", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(invalidPayload),
    });

    const res = await POST(req);
    expect(res.status).toBe(400);
  });

  it("safely restores targets and custom rules when action is restore", async () => {
    const restorePayload = {
      platform: "Veydris Security Operations",
      schemaVersion: 2,
      action: "restore",
      data: {
        targets: [
          {
            name: "Restored Test Target",
            url: "https://test-restore.veydris.internal",
            environment: "staging",
            securityScore: 95,
            sslStatus: "Valid",
          },
        ],
        customRules: [
          {
            id: "test-rule-restore-1",
            name: "Test Restored Rule",
            description: "Rule created via disaster recovery",
            severity: "MEDIUM",
            matchType: "header_missing",
            pattern: "X-Restore-Test",
            remediation: "Add header",
            enabled: true,
          },
        ],
      },
    };

    const req = new Request("http://localhost:3000/api/backup", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(restorePayload),
    });

    const res = await POST(req);
    expect(res.status).toBe(200);
    const data = await res.json();
    expect(data.success).toBe(true);
    expect(data.restored).toBe(true);
    expect(data.counts.targets).toBe(1);
    expect(data.counts.customRules).toBe(1);
  });
});
