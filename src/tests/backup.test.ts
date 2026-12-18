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

  it("exports bounded workspace records with an unkeyed SHA-256 checksum", async () => {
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
    expect(bundle.scope).toBe("bounded-record-export");
    expect(bundle.provenance).toBe("unverified-stored-records");
    expect(bundle.data).not.toHaveProperty("webhookConfig");
    expect(bundle.checksum).toBeDefined();
    expect(bundle.counts).toBeDefined();
    expect(bundle.counts.targets).toBeGreaterThan(0);
    expect(bundle.data).toBeDefined();
    expect(Array.isArray(bundle.data.targets)).toBe(true);
    expect(Array.isArray(bundle.data.vulnerabilities)).toBe(true);
    const review = await POST(new Request("http://localhost:3000/api/backup", {
      method: "POST", headers: { cookie: `veydris_session=${adminToken}` }, body: JSON.stringify(bundle),
    }));
    expect(review.status).toBe(200);
    expect((await review.json()).checksumMatched).toBe(true);
  });

  it("validates backup bundle structure and schemaVersion on POST", async () => {
    const validPayload = {
      platform: "Veydris Security Operations",
      schemaVersion: 2,
      counts: { targets: 0 },
      data: { targets: [] },
    };

    const req = new Request("http://localhost:3000/api/backup", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        cookie: `veydris_session=${adminToken}`,
      },
      body: JSON.stringify({ ...validPayload, checksum: crypto.createHash("sha256").update(JSON.stringify(validPayload)).digest("hex") }),
    });

    const res = await POST(req);
    expect(res.status).toBe(200);
    const data = await res.json();
    expect(data.success).toBe(true);
    expect(data.checksumMatched).toBe(true);
    expect(data.authenticity).toBe("unverified");
    expect(data.restored).toBe(false);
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

  it("rejects restore without writing targets or custom rules", async () => {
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

    const { prisma } = await import("@/lib/db/prisma");
    const targetBefore = await prisma.target.findMany({ where: { url: "https://test-restore.example.com" } });
    const ruleBefore = await prisma.customRule.findMany({ where: { id: "test-rule-restore-1" } });
    const res = await POST(req);
    expect(res.status).toBe(409);
    expect(await prisma.target.findMany({ where: { url: "https://test-restore.example.com" } })).toEqual(targetBefore);
    expect(await prisma.customRule.findMany({ where: { id: "test-rule-restore-1" } })).toEqual(ruleBefore);
  }, 15000);
});
