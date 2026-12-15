import crypto from "crypto";
import { describe, it, expect, beforeAll } from "vitest";
import { BRAND } from "@/config/brand";
import { GET, POST } from "@/app/api/backup/route";
import { createSignedSessionToken } from "@/lib/auth/sessionToken";

describe("Database Backup & Disaster Recovery Engine", () => {
  let adminToken: string;

  beforeAll(async () => {
    adminToken = await createSignedSessionToken({ email: "admin@veydris.io", role: "ADMIN" });
  });

  it("rejects unauthenticated requests with HTTP 401", async () => {
    const req = new Request("http://localhost:3000/api/backup");
    const res = await GET(req);
    expect(res.status).toBe(401);
  });

  it("exports complete disaster recovery JSON bundle with SHA-256 checksum", async () => {
    const req = new Request("http://localhost:3000/api/backup", {
      headers: { cookie: `veydris_session=${adminToken}` },
    });
    const res = await GET(req);
    expect(res.status).toBe(200);
    expect(res.headers.get("Content-Type")).toContain("application/json");
    expect(res.headers.get("X-Backup-Checksum")).toBeDefined();
    expect(res.headers.get("Cache-Control")).toBe("no-store, private");

    const bundle = await res.json();
    expect(bundle.platform).toBe(`${BRAND.name} Security Operations`);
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
      headers: {
        "Content-Type": "application/json",
        cookie: `veydris_session=${adminToken}`,
      },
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
      headers: {
        "Content-Type": "application/json",
        cookie: `veydris_session=${adminToken}`,
      },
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
            url: "https://test-restore.example.com",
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

    const checksum = crypto
      .createHash("sha256")
      .update(
        JSON.stringify({
          platform: restorePayload.platform,
          schemaVersion: restorePayload.schemaVersion,
          data: restorePayload.data,
        })
      )
      .digest("hex");

    const req = new Request("http://localhost:3000/api/backup", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        cookie: `veydris_session=${adminToken}`,
      },
      body: JSON.stringify({ ...restorePayload, checksum }),
    });

    const res = await POST(req);
    expect(res.status).toBe(200);
    const data = await res.json();
    expect(data.success).toBe(true);
    expect(data.restored).toBe(true);
    expect(data.counts.targets).toBe(1);
    expect(data.counts.customRules).toBe(1);
  }, 15000);
});
