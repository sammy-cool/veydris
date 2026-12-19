import { describe, expect, it } from "vitest";
import { randomUUID } from "node:crypto";
import { prisma } from "@/lib/db/prisma";
import { createSignedSessionToken } from "@/lib/auth/sessionToken";
import { GET as listKeys, POST as createKey, DELETE as revokeKey } from "@/app/api/keys/route";
import { PATCH as updateMember } from "@/app/api/settings/team/route";

describe("workspace governance assurance", () => {
  it("keeps key secrets out of list/audit responses and rejects bearer governance mutations", async () => {
    const workspaceId = `ws_governance_${randomUUID()}`;
    const email = `${workspaceId}@example.test`;
    const user = await prisma.user.create({ data: { workspaceId, name: "Governance administrator", email, role: "ADMIN", passwordHash: "unused" } });
    const token = await createSignedSessionToken({ uid: user.id, wid: workspaceId, tv: user.tokenVersion, email, role: "ADMIN" });
    const headers = { cookie: `veydris_session=${token}`, "content-type": "application/json", origin: "https://workspace.example.test" };
    const url = "https://workspace.example.test/api/keys";
    try {
      const created = await createKey(new Request(url, { method: "POST", headers, body: JSON.stringify({ name: "Governance fixture", role: "ADMIN" }) }));
      expect(created.status).toBe(201);
      expect(created.headers.get("cache-control")).toContain("no-store");
      const key = await created.json();
      expect(key.token).toMatch(/^vyd_[a-f0-9]{64}$/);
      const listed = await listKeys(new Request(url, { headers }));
      expect(listed.status).toBe(200);
      const text = await listed.text();
      expect(text).not.toContain(key.token);
      expect(text).not.toContain("keyHash");
      const bearer = { authorization: `Bearer ${key.token}`, "content-type": "application/json" };
      const denied = await createKey(new Request(url, { method: "POST", headers: bearer, body: "{}" }));
      expect(denied.status).toBe(403);
      const teamDenied = await updateMember(new Request("https://workspace.example.test/api/settings/team", { method: "PATCH", headers: bearer, body: JSON.stringify({ action: "revoke_sessions", userId: user.id }) }));
      expect(teamDenied.status).toBe(403);
      const revoked = await revokeKey(new Request(`${url}?id=${key.id}`, { method: "DELETE", headers }));
      expect(revoked.status).toBe(200);
      const audit = await prisma.auditLog.findMany({ where: { workspaceId } });
      expect(audit.map(row => row.action).sort()).toEqual(["API_KEY_CREATED", "API_KEY_REVOKED"]);
      expect(JSON.stringify(audit)).not.toContain(key.token);
    } finally {
      await prisma.apiKey.deleteMany({ where: { workspaceId } });
      await prisma.auditLog.deleteMany({ where: { workspaceId } });
      await prisma.user.deleteMany({ where: { workspaceId } });
    }
  });
});
