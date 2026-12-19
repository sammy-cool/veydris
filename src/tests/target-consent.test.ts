import { describe, expect, it } from "vitest";
import { randomUUID } from "node:crypto";
import { prisma } from "@/lib/db/prisma";
import { createSignedSessionToken } from "@/lib/auth/sessionToken";
import { AUTH_CONSTANTS } from "@/constants";
import { GET, POST } from "@/app/api/targets/consent/route";

// Actual Prisma + route coverage, with no network destination requests.
describe("Target consent reference lifecycle", () => {
  it("requires two distinct admins, binds versions, audits changes and preserves tenant isolation", async () => {
    const workspaceId = `consent-${randomUUID()}`;
    const foreign = `foreign-${randomUUID()}`;
    try {
      const users: Awaited<ReturnType<typeof prisma.user.create>>[] = [];
      for (const [i, wid] of [workspaceId, workspaceId, foreign].entries()) {
        users.push(await prisma.user.create({ data: { workspaceId: wid, email: `${wid}-${i}@example.test`, name: `Fixture ${i}`, role: "ADMIN", passwordHash: "unused" } }));
      }
      const headers = await Promise.all(users.map(async (user) => ({ Cookie: `${AUTH_CONSTANTS.SESSION_COOKIE_NAME}=${await createSignedSessionToken({ uid: user.id, wid: user.workspaceId, email: user.email, role: "ADMIN", tv: user.tokenVersion })}`, Origin: "https://veydris.example.test", "Content-Type": "application/json" })));
      const target = await prisma.target.create({ data: { workspaceId, name: "Consent fixture", url: "https://service.example.com", environment: "staging" } });
      const url = `https://veydris.example.test/api/targets/consent?targetId=${target.id}`;
      const read = async (i: number) => GET(new Request(url, { headers: headers[i] }));
      let currentEnvironment = "staging";
      const write = async (i: number, body: object, origin = "https://veydris.example.test") => POST(new Request(url, { method: "POST", headers: { ...headers[i], Origin: origin }, body: JSON.stringify({ expectedUrl: target.url, expectedEnvironment: currentEnvironment, ...body }) }));
      const submit = { action: "submit", expectedVersion: null, confirmed: true, ownerReference: "TEAM-1", approvalReference: "SEC-1", expiresOnUtc: new Date(Date.now() + 7 * 86_400_000).toISOString().slice(0, 10) };
      expect((await GET(new Request(url))).status).toBe(403);
      expect((await read(2)).status).toBe(404);
      expect((await write(0, submit, "https://other.example.test")).status).toBe(403);
      expect((await write(0, submit)).status).toBe(200);
      const pending = await (await read(0)).json();
      expect(pending).toMatchObject({ status: "PENDING_REVIEW", canReview: false, executionAuthorization: "NOT_GRANTED" });
      expect((await (await read(1)).json()).canReview).toBe(true);
      const review = { action: "review", expectedVersion: pending.version, confirmed: true };
      expect((await write(0, review)).status).toBe(409);
      expect((await write(2, review)).status).toBe(404);
      expect((await write(1, review)).status).toBe(200);
      const reviewed = await (await read(1)).json();
      expect(reviewed).toMatchObject({ status: "REFERENCES_REVIEWED", executionAuthorization: "NOT_GRANTED", canReview: false });
      expect(reviewed.version).not.toBe(pending.version);
      expect((await write(0, { action: "revoke", expectedVersion: pending.version })).status).toBe(409);
      expect((await write(0, { ...submit, expectedVersion: reviewed.version })).status).toBe(200);
      const replacement = await (await read(1)).json();
      expect(replacement).toMatchObject({ status: "PENDING_REVIEW", canReview: true, reviewedAt: null });
      await prisma.target.update({ where: { id: target.id }, data: { environment: "production" } });
      expect(await (await read(1)).json()).toMatchObject({ status: "STALE_SCOPE", canReview: false });
      expect((await write(0, { action: "revoke", expectedVersion: replacement.version })).status).toBe(409);
      currentEnvironment = "production";
      expect((await write(1, { ...review, expectedVersion: replacement.version })).status).toBe(409);
      expect((await write(0, { action: "revoke", expectedVersion: replacement.version })).status).toBe(200);
      expect(await (await read(1)).json()).toMatchObject({ status: "REVOKED", executionAuthorization: "NOT_GRANTED" });
      expect(await prisma.auditLog.count({ where: { workspaceId, targetId: target.id, action: { startsWith: "TARGET_CONSENT_" } } })).toBe(4);
      expect(await prisma.scanJob.count({ where: { targetId: target.id } })).toBe(0);
      await prisma.target.delete({ where: { id: target.id } });
      expect(await prisma.targetConsentRecord.findUnique({ where: { targetId: target.id } })).toBeNull();
    } finally {
      await prisma.auditLog.deleteMany({ where: { workspaceId } });
      await prisma.rateLimitRecord.deleteMany({ where: { key: `target-consent:${workspaceId}` } });
      await prisma.target.deleteMany({ where: { workspaceId } });
      await prisma.user.deleteMany({ where: { workspaceId: { in: [workspaceId, foreign] } } });
    }
  });
});
