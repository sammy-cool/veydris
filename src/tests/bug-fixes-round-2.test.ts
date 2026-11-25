import { describe, it, expect } from "vitest";
import { SonarQubeClient } from "@/lib/sonar/sonarClient";
import { POST as sonarSyncPost } from "@/app/api/sonar/sync/route";
import { GET as subdomainsGet, POST as subdomainsPost } from "@/app/api/targets/subdomains/route";
import { POST as backupPost } from "@/app/api/backup/route";
import { POST as stressPost } from "@/app/api/stress-test/route";
import { POST as sonarWebhookPost } from "@/app/api/sonar/webhook/route";
import { createSignedSessionToken } from "@/lib/auth/sessionToken";
import { prisma } from "@/lib/db/prisma";
import { NextRequest } from "next/server";

describe("Verification of 7 Deep Codebase Bug Fixes", () => {
  it("Bug 1: SonarQubeClient blocks SSRF attempts against loopback/metadata targets", async () => {
    const res = await SonarQubeClient.testConnection("http://127.0.0.1:9000", "dummy-token");
    expect(res.success).toBe(false);
    expect(res.error).toContain("SSRF Security Violation");

    const metadataRes = await SonarQubeClient.testConnection("http://169.254.169.254/latest/meta-data", "dummy-token");
    expect(metadataRes.success).toBe(false);
    expect(metadataRes.error).toContain("SSRF Security Violation");
  });

  it("Bug 1b: POST /api/sonar/sync rejects unauthenticated requests", async () => {
    const req = new NextRequest("http://localhost:3000/api/sonar/sync", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ targetId: "test-target", projectKey: "test-key" }),
    });

    const res = await sonarSyncPost(req);
    expect(res.status).toBe(401);
  });

  it("Bug 2: GET & POST /api/targets/subdomains enforce authentication", async () => {
    const unauthGet = new Request("http://localhost:3000/api/targets/subdomains?domain=example.com");
    const getRes = await subdomainsGet(unauthGet);
    expect(getRes.status).toBe(401);

    const unauthPost = new Request("http://localhost:3000/api/targets/subdomains", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ domain: "example.com" }),
    });
    const postRes = await subdomainsPost(unauthPost);
    expect(postRes.status).toBe(401);
  });

  it("Bug 3: POST /api/backup rejects backups with tampered SHA-256 checksums", async () => {
    const adminToken = await createSignedSessionToken({ email: "admin@veydris.local", role: "ADMIN" });

    const tamperedPayload = {
      platform: "Veydris Security Operations",
      schemaVersion: 2,
      counts: { targets: 1 },
      checksum: "tampered_fake_hash_1234567890abcdef",
      data: { targets: [] },
    };

    const req = new Request("http://localhost:3000/api/backup", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        cookie: `veydris_session=${adminToken}`,
      },
      body: JSON.stringify(tamperedPayload),
    });

    const res = await backupPost(req);
    expect(res.status).toBe(400);
    const data = await res.json();
    expect(data.error).toContain("checksum mismatch");
  });

  it("Bug 6: Stress test route clamps excessive duration and concurrency to prevent OOM DoS", async () => {
    const adminToken = await createSignedSessionToken({ email: "admin@veydris.local", role: "ADMIN" });

    const req = new Request("http://localhost:3000/api/stress-test", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        cookie: `veydris_session=${adminToken}`,
      },
      body: JSON.stringify({
        targetUrl: "https://example.com",
        durationSec: 9999999,
        concurrency: 500000,
        mockMode: true,
      }),
    });

    const res = await stressPost(req);
    expect(res.status).toBe(200);
    const result = await res.json();
    expect(result.durationMs).toBeLessThanOrEqual(60000);
    expect(result.concurrency).toBeLessThanOrEqual(100);
  });

  it("Bug 7: Sonar webhook rejects unsigned / invalid secrets when token configured", async () => {
    // Configure Sonar token temporarily in SQLite
    const existing = await prisma.sonarConfig.findFirst();
    if (existing) {
      await prisma.sonarConfig.update({
        where: { id: existing.id },
        data: { token: "secure_sonar_secret_token_123" },
      });
    } else {
      await prisma.sonarConfig.create({
        data: {
          serverUrl: "https://sonarcloud.io",
          token: "secure_sonar_secret_token_123",
        },
      });
    }

    const unauthReq = new NextRequest("http://localhost:3000/api/sonar/webhook", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        project: { key: "veydris_test" },
        qualityGate: { status: "OK" },
      }),
    });

    const unauthRes = await sonarWebhookPost(unauthReq);
    expect(unauthRes.status).toBe(401);

    // Clean up sonar config
    await prisma.sonarConfig.deleteMany();
  });
});
