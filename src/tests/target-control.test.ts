import { describe, expect, it } from "vitest";
import { randomUUID } from "node:crypto";
import { prisma } from "@/lib/db/prisma";
import { issueControlChallenge, readControlChallenge, readControlScope, recordControlObservation, revokeControlChallenge } from "@/lib/repositories/targetControlRepository";
import { controlState } from "@/lib/domain/targetControlPolicy";

// Uses the disposable verification database; never calls external DNS.
describe("Durable target control challenge", () => {
  it("isolates scope, rejects replaced and revoked observations and records lifecycle audit events", async () => {
    const workspaceId = `control-${randomUUID()}`;
    try {
      const target = await prisma.target.create({ data: { workspaceId, name: "Control fixture", url: "https://service.example.com", environment: "staging" } });
      const scope = await readControlScope(target.id, workspaceId);
      if (!scope) throw new Error("Fixture missing");
      expect(await readControlScope(target.id, "another-workspace")).toBeNull();
      const first = await issueControlChallenge(scope, "fixture-reviewer");
      const second = await issueControlChallenge(scope, "fixture-reviewer");
      expect(second.nonce).not.toBe(first.nonce);
      expect(await readControlChallenge({ ...scope, workspaceId: "another-workspace" })).toBeNull();
      expect(await recordControlObservation(scope, first, "fixture-reviewer")).toBe(false);
      expect(await recordControlObservation(scope, second, "fixture-reviewer")).toBe(true);
      const observed = await readControlChallenge(scope);
      if (!observed) throw new Error("Observation missing");
      expect(controlState(observed, scope)).toBe("DNS_CONTROL_OBSERVED");
      expect(await revokeControlChallenge(scope, observed, "fixture-reviewer")).toBe(true);
      expect(await recordControlObservation(scope, second, "fixture-reviewer")).toBe(false);
      expect(await prisma.auditLog.count({ where: { workspaceId, targetId: target.id } })).toBe(4);
      await prisma.target.delete({ where: { id: target.id } });
      expect(await readControlChallenge(scope)).toBeNull();
    } finally {
      await prisma.auditLog.deleteMany({ where: { workspaceId } });
      await prisma.target.deleteMany({ where: { workspaceId } });
    }
  });
});

describe("Target control API", () => {
  it("requires persisted admin and same origin, and never resolves DNS with the default empty allowlist", async () => {
    const { createSignedSessionToken } = await import("@/lib/auth/sessionToken");
    const { AUTH_CONSTANTS } = await import("@/constants");
    const { GET, POST } = await import("@/app/api/targets/control/route");
    const workspaceId = `control-api-${randomUUID()}`;
    try {
      const user = await prisma.user.create({ data: { workspaceId, email: `${workspaceId}@example.test`, name: "Fixture admin", role: "ADMIN", passwordHash: "unused" } });
      const target = await prisma.target.create({ data: { workspaceId, name: "Fixture", url: "https://service.example.com" } });
      const token = await createSignedSessionToken({ uid: user.id, wid: workspaceId, email: user.email, role: "ADMIN", tv: user.tokenVersion });
      const url = `https://veydris.example.test/api/targets/control?targetId=${target.id}`;
      const headers = { Cookie: `${AUTH_CONSTANTS.SESSION_COOKIE_NAME}=${token}`, Origin: "https://veydris.example.test" };
      expect((await GET(new Request(url))).status).toBe(403);
      expect((await POST(new Request(`${url}&action=issue`, { method: "POST", headers: { ...headers, Origin: "https://other.example.test" } }))).status).toBe(403);
      expect((await POST(new Request(`${url}&action=issue`, { method: "POST", headers }))).status).toBe(201);
      expect(await (await GET(new Request(url, { headers }))).json()).toMatchObject({ status: "PENDING", verificationAvailable: false, executionAuthorization: "NOT_GRANTED" });
      expect((await POST(new Request(`${url}&action=check`, { method: "POST", headers }))).status).toBe(409);
      expect((await POST(new Request(`${url}&action=revoke`, { method: "POST", headers }))).status).toBe(200);
      expect(await (await GET(new Request(url, { headers }))).json()).toMatchObject({ status: "REVOKED", executionAuthorization: "NOT_GRANTED" });
    } finally {
      await prisma.auditLog.deleteMany({ where: { workspaceId } });
      await prisma.target.deleteMany({ where: { workspaceId } });
      await prisma.user.deleteMany({ where: { workspaceId } });
    }
  });
});
