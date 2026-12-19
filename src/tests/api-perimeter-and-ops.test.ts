import { describe, it, expect, vi, afterEach } from "vitest";
import { randomUUID } from "node:crypto";
import { lookup } from "node:dns/promises";
import { resolveOrCreateScanTarget } from "@/lib/repositories/scanRepository";
import { GET as getBadge } from "@/app/api/badge/route";
import { GET as getStats } from "@/app/api/stats/route";
import { createSignedSessionToken } from "@/lib/auth/sessionToken";
import { prisma } from "@/lib/db/prisma";
import { GET as auditLogsGet } from "@/app/api/audit-logs/route";
import { GET as keysGet, POST as keysPost, DELETE as keysDelete } from "@/app/api/keys/route";
import { GET as webhookGet, POST as webhookPost } from "@/app/api/settings/webhook/route";
import {
  GET as targetsGet,
  POST as targetsPost,
  PATCH as targetsPatch,
  DELETE as targetsDelete,
} from "@/app/api/targets/route";
import { GitHubPrBot } from "@/lib/remediation/githubPrBot";

// Resolve only fixture hosts; keep the production SSRF checks in every route.
vi.mock("node:dns/promises", async (importOriginal) => ({
  ...await importOriginal<typeof import("node:dns/promises")>(),
  lookup: vi.fn(async (hostname: string) => {
    if (hostname === "webhook.example.test") {
      return [{ address: "93.184.216.34", family: 4 }];
    }
    throw new Error(`No DNS fixture for ${hostname}`);
  }),
}));

describe("Comprehensive API Perimeter, Operations & Integration Suite", () => {
  const createdTargetIds: string[] = [];

  afterEach(async () => {
    vi.restoreAllMocks();
    for (const id of createdTargetIds.splice(0)) {
      await prisma.target.delete({ where: { id } }).catch(() => {});
    }
  });

  it("enforces RBAC and returns structured audit logs on GET /api/audit-logs", async () => {
    const unauth = await auditLogsGet(new Request("http://localhost/api/audit-logs"));
    expect(unauth.status).toBe(401);

    const opToken = await createSignedSessionToken({ email: "op@veydris.test", role: "OPERATOR" });
    const forbidden = await auditLogsGet(
      new Request("http://localhost/api/audit-logs", { headers: { Cookie: `veydris_session=${opToken}` } })
    );
    expect(forbidden.status).toBe(403);

    const auditorToken = await createSignedSessionToken({ email: "aud@veydris.test", role: "AUDITOR" });
    const okRes = await auditLogsGet(
      new Request("http://localhost/api/audit-logs?limit=10", {
        headers: { Cookie: `veydris_session=${auditorToken}` },
      })
    );
    expect(okRes.status).toBe(200);
    const body = await okRes.json();
    expect(body.success).toBe(true);
    expect(Array.isArray(body.logs)).toBe(true);
  });

  it("manages API keys lifecycle (create, list, revoke) with strict ADMIN RBAC", async () => {
    const opToken = await createSignedSessionToken({ email: "op@veydris.test", role: "OPERATOR" });
    const forbidden = await keysGet(
      new Request("http://localhost/api/keys", { headers: { Cookie: `veydris_session=${opToken}` } })
    );
    expect(forbidden.status).toBe(403);

    const adminToken = await createSignedSessionToken({ email: "admin@veydris.test", role: "ADMIN" });
    const createRes = await keysPost(
      new Request("http://localhost/api/keys", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: `veydris_session=${adminToken}` },
        body: JSON.stringify({ name: "E2E CI Runner Key" }),
      })
    );
    expect(createRes.status).toBe(201);
    const created = await createRes.json();
    expect(created.token).toMatch(/^vyd_/);

    const listRes = await keysGet(
      new Request("http://localhost/api/keys", { headers: { Cookie: `veydris_session=${adminToken}` } })
    );
    expect(listRes.status).toBe(200);
    const keysList = await listRes.json();
    expect(keysList.some((k: { id: string }) => k.id === created.id)).toBe(true);

    const badDelete = await keysDelete(
      new Request("http://localhost/api/keys", {
        method: "DELETE",
        headers: { Cookie: `veydris_session=${adminToken}` },
      })
    );
    expect(badDelete.status).toBe(400);

    const delRes = await keysDelete(
      new Request(`http://localhost/api/keys?id=${created.id}`, {
        method: "DELETE",
        headers: { Cookie: `veydris_session=${adminToken}` },
      })
    );
    expect(delRes.status).toBe(200);
  });

  it("rejects invalid webhook metadata and stores redacted paused preferences on /api/settings/webhook", async () => {
    const adminToken = await createSignedSessionToken({ email: "admin@veydris.test", role: "ADMIN" });

    const getRes = await webhookGet(
      new Request("http://localhost/api/settings/webhook", {
        headers: { Cookie: `veydris_session=${adminToken}` },
      })
    );
    expect(getRes.status).toBe(200);

    const ssrfRes = await webhookPost(
      new Request("http://localhost/api/settings/webhook", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: `veydris_session=${adminToken}` },
        body: JSON.stringify({ url: "http://127.0.0.1:8080/internal-hook", enabled: true }),
      })
    );
    expect(ssrfRes.status).toBe(400);

    const validRes = await webhookPost(
      new Request("http://localhost/api/settings/webhook", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: `veydris_session=${adminToken}` },
        body: JSON.stringify({
          url: "https://webhook.example.test/veydris-webhook",
          enabled: true,
          notifyOnCritical: true,
          notifyOnHigh: false,
        }),
      })
    );
    expect(validRes.status).toBe(200);
    const saved = await validRes.json();
    expect(saved).toMatchObject({ configuredEnabled: true, enabled: false, hasUrl: true, deliveryAvailable: false, notifyOnHigh: false });
    expect(saved).not.toHaveProperty("url");
    const readBack = await webhookGet(new Request("http://localhost/api/settings/webhook", { headers: { Cookie: `veydris_session=${adminToken}` } }));
    expect(await readBack.json()).toMatchObject({ configuredEnabled: true, enabled: false, hasUrl: true });
    expect(readBack.headers.get("Cache-Control")).toBe("no-store");
  });

  it("handles full Target CRUD, 409 duplicate check, paused health refresh & deletion on /api/targets", async () => {
    const adminToken = await createSignedSessionToken({ email: "admin@veydris.test", role: "ADMIN" });
    const uniqueUrl = `https://target-${randomUUID()}.example.test`;

    const missingFields = await targetsPost(
      new Request("http://localhost/api/targets", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: `veydris_session=${adminToken}` },
        body: JSON.stringify({ name: "Incomplete" }),
      })
    );
    expect(missingFields.status).toBe(400);

    const lookupCount = vi.mocked(lookup).mock.calls.length;
    const createdRes = await targetsPost(
      new Request("http://localhost/api/targets", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: `veydris_session=${adminToken}` },
        body: JSON.stringify({ name: "API Perimeter Test", url: uniqueUrl, environment: "staging" }),
      })
    );
    expect(createdRes.status).toBe(201);
    const created = await createdRes.json();
    createdTargetIds.push(created.id);
    expect(created.sslStatus).toBe("Unassessed");
    expect(created.securityScore).toBe(0);
    expect(created.probeDetails).toBeUndefined();
    expect(vi.mocked(lookup).mock.calls.length).toBe(lookupCount);
    const headers = { Cookie: `veydris_session=${adminToken}` };
    const badge = await getBadge(new Request(`http://localhost/api/badge?targetId=${created.id}`, { headers }));
    expect(await badge.text()).toContain("Assessment Incomplete");
    const stats = await getStats(new Request(`http://localhost/api/stats?targetId=${created.id}`, { headers }));
    expect(await stats.json()).toMatchObject({ securityPostureScore: null, unassessedTargets: 1, postureTrends: [] });

    const dupRes = await targetsPost(
      new Request("http://localhost/api/targets", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: `veydris_session=${adminToken}` },
        body: JSON.stringify({ name: "Duplicate", url: uniqueUrl }),
      })
    );
    expect(dupRes.status).toBe(409);

    const listRes = await targetsGet(
      new Request("http://localhost/api/targets", { headers: { Cookie: `veydris_session=${adminToken}` } })
    );
    expect(listRes.status).toBe(200);

    const patchRes = await targetsPatch(
      new Request("http://localhost/api/targets", {
        method: "PATCH",
        headers: { "Content-Type": "application/json", Cookie: `veydris_session=${adminToken}` },
        body: JSON.stringify({ id: created.id }),
      })
    );
    expect(patchRes.status).toBe(409);
    expect((await patchRes.json()).status).toBe("PAUSED");
    expect((await prisma.target.findUnique({ where: { id: created.id } }))?.sslStatus).toBe("Unassessed");
    expect(vi.mocked(lookup).mock.calls.length).toBe(lookupCount);
    const implicit = await resolveOrCreateScanTarget({ targetUrl: `https://implicit-${randomUUID()}.example.test`, workspaceId: created.workspaceId });
    expect(implicit).not.toBeNull();
    if (implicit) createdTargetIds.push(implicit.id);
    expect(implicit).toMatchObject({ sslStatus: "Unassessed", securityScore: 0 });
    expect(vi.mocked(lookup).mock.calls.length).toBe(lookupCount);

    const delRes = await targetsDelete(
      new Request(`http://localhost/api/targets?id=${created.id}`, {
        method: "DELETE",
        headers: { Cookie: `veydris_session=${adminToken}` },
      })
    );
    expect(delRes.status).toBe(200);
    createdTargetIds.splice(createdTargetIds.indexOf(created.id), 1);
  });

  it("handles GitHubPrBot LIVE mode via mocked GitHub REST API and reports API errors gracefully", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch");
    fetchMock
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ object: { sha: "base-sha-123" } }), { status: 200 })
      )
      .mockResolvedValueOnce(new Response(JSON.stringify({ ref: "refs/heads/fix" }), { status: 201 }))
      .mockResolvedValueOnce(new Response(JSON.stringify({ sha: "file-sha-1" }), { status: 200 }))
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ commit: { sha: "commit-sha-9" } }), { status: 200 })
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({ number: 42, html_url: "https://github.com/sammy-cool/veydris/pull/42" }),
          { status: 201 }
        )
      );

    const liveRes = await GitHubPrBot.createSecurityPr({
      repo: "sammy-cool/veydris",
      githubToken: "ghp_mocked_token_for_unit_test",
      filePath: "src/app/api/test.ts",
      remediatedContent: "// hardened",
      prTitle: "[Security] Harden endpoint",
      prBody: "Patch applied",
      dryRun: false,
    });
    expect(liveRes.success).toBe(true);
    expect(liveRes.mode).toBe("LIVE");
    expect(liveRes.prNumber).toBe(42);

    // Error branch
    fetchMock.mockResolvedValueOnce(new Response(JSON.stringify({ message: "Bad credentials" }), { status: 401 }));
    const errRes = await GitHubPrBot.createSecurityPr({
      repo: "sammy-cool/veydris",
      githubToken: "ghp_invalid",
      filePath: "src/app/api/test.ts",
      remediatedContent: "// hardened",
      prTitle: "[Security] Harden endpoint",
      prBody: "Patch applied",
      dryRun: false,
    });
    expect(errRes.success).toBe(false);
    expect(errRes.error).toBeDefined();
  });
});
