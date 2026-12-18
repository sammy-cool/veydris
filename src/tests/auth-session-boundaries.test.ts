import crypto from "node:crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { POST as recoveryPost } from "@/app/api/auth/recovery/route";
import { POST as totpPost } from "@/app/api/auth/2fa/route";
import {
  DELETE as sessionDelete,
  GET as sessionGet,
  POST as sessionPost,
} from "@/app/api/auth/session/route";
import { AUTH_CONSTANTS } from "@/constants";
import { validateRequestAuth } from "@/lib/auth/apiKeyValidator";
import { GET as targetsGet, DELETE as targetsDelete } from "@/app/api/targets/route";
import { GET as eventsGet } from "@/app/api/events/route";
import { broadcastSystemEvent, systemEventBus } from "@/lib/events/systemEventBus";
import { createSignedSessionToken } from "@/lib/auth/sessionToken";
import { hashPassword, verifyPassword } from "@/lib/auth/password";
import { computeTotpToken, generateTotpSecret } from "@/lib/auth/totp";
import { prisma } from "@/lib/db/prisma";
import {
  createPasswordResetTokenRecord,
  provisionInvitedUserAtomic,
} from "@/lib/repositories/userRepository";
import { encryptSecretAtRest } from "@/lib/security/secretBox";

const currentPassword = "Existing-password!2026";
const nextPassword = "Replacement-password!2026";
const workspaceIds: string[] = [];
const sessionIds: string[] = [];

function request(path: string, method = "GET", body?: Record<string, unknown>, token?: string) {
  return new Request(`http://localhost:3000${path}`, {
    method,
    headers: {
      ...(body ? { "Content-Type": "application/json" } : {}),
      ...(token ? { cookie: `${AUTH_CONSTANTS.SESSION_COOKIE_NAME}=${token}` } : {}),
    },
    ...(body ? { body: JSON.stringify(body) } : {}),
  });
}

async function createUser(options: { mfa?: boolean; missingSecret?: boolean } = {}) {
  const suffix = crypto.randomUUID();
  const workspace = await prisma.workspace.create({
    data: { name: "Authentication regression workspace", slug: `auth-boundary-${suffix}` },
  });
  workspaceIds.push(workspace.id);
  const secret = options.mfa ? generateTotpSecret() : null;
  const user = await prisma.user.create({
    data: {
      workspaceId: workspace.id,
      email: `auth-boundary-${suffix}@example.test`,
      name: "Authentication regression user",
      passwordHash: hashPassword(currentPassword),
      role: "ADMIN",
      totpEnabled: Boolean(options.mfa),
      totpSecret: secret && !options.missingSecret ? encryptSecretAtRest(secret) : null,
    },
  });
  return { user, secret };
}

async function createSession(user: Awaited<ReturnType<typeof createUser>>["user"]) {
  const jti = crypto.randomUUID();
  sessionIds.push(jti);
  return createSignedSessionToken({
    uid: user.id,
    wid: user.workspaceId,
    tv: user.tokenVersion,
    jti,
    email: user.email,
    name: user.name,
    role: user.role,
  });
}

beforeEach(() => {
  // Exercise persistent production authentication, including revocation failures.
  vi.stubEnv("NODE_ENV", "production");
  vi.stubEnv("SESSION_SECRET", crypto.randomBytes(32).toString("hex"));
  vi.stubEnv("ENCRYPTION_KEY", crypto.randomBytes(32).toString("hex"));
});

afterEach(async () => {
  try {
    await prisma.revokedSession.deleteMany({ where: { jti: { in: sessionIds.splice(0) } } });
    const ids = workspaceIds.splice(0);
    await prisma.auditLog.deleteMany({ where: { workspaceId: { in: ids } } });
    await prisma.user.deleteMany({ where: { workspaceId: { in: ids } } });
    await prisma.workspace.deleteMany({ where: { id: { in: ids } } });
  } finally {
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
  }
});

describe("Password recovery preserves authentication boundaries", () => {
  it.each(["RESET", "INVITE"] as const)(
    "does not bypass active MFA when redeeming a %s token",
    async (purpose) => {
      const { user, secret } = await createUser({ mfa: true });
      const oldSession = await createSession(user);
      const { rawToken } = await createPasswordResetTokenRecord(user.id, purpose);

      const response = await recoveryPost(
        request("/api/auth/recovery", "POST", { token: rawToken, password: nextPassword }, oldSession)
      );
      expect(response.status).toBe(200);
      const recoveryCookie = response.headers.get("set-cookie")?.split(";")[0] ?? "";
      const sessionAfterRecovery = await sessionGet(
        new Request("http://localhost:3000/api/auth/session", { headers: { cookie: recoveryCookie } })
      );
      expect(sessionAfterRecovery.status).toBe(401);
      expect(await response.json()).toMatchObject({ success: true, requiresLogin: true });
      expect(response.headers.get("set-cookie")).toContain("Max-Age=0");

      const updatedUser = await prisma.user.findUniqueOrThrow({ where: { id: user.id } });
      expect(verifyPassword(nextPassword, updatedUser.passwordHash)).toBe(true);
      expect(updatedUser.totpEnabled).toBe(true);
      expect(updatedUser.totpSecret).toBe(user.totpSecret);
      expect(updatedUser.tokenVersion).toBe(user.tokenVersion + 1);
      expect((await sessionGet(request("/api/auth/session", "GET", undefined, oldSession))).status).toBe(401);

      const withoutMfa = await sessionPost(
        request("/api/auth/session", "POST", { email: user.email, password: nextPassword })
      );
      expect(await withoutMfa.json()).toMatchObject({ requires2fa: true });
      expect(withoutMfa.headers.get("set-cookie")).toBeNull();

      const withMfa = await sessionPost(
        request("/api/auth/session", "POST", {
          email: user.email,
          password: nextPassword,
          totpCode: computeTotpToken(secret!),
        })
      );
      expect(withMfa.status).toBe(200);
      const authenticated = await withMfa.json();
      expect(authenticated.token).toEqual(expect.any(String));
      expect((await sessionGet(request("/api/auth/session", "GET", undefined, authenticated.token))).status).toBe(200);
    }
  );

  it("requires normal sign-in after a password reset and rejects a consumed link", async () => {
    const { user } = await createUser();
    const { rawToken } = await createPasswordResetTokenRecord(user.id);
    const response = await recoveryPost(
      request("/api/auth/recovery", "POST", { token: rawToken, password: nextPassword })
    );
    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({ success: true, requiresLogin: true });
    expect(response.headers.get("set-cookie")).toContain("Max-Age=0");

    const replay = await recoveryPost(
      request("/api/auth/recovery", "POST", { token: rawToken, password: "Unauthorized-change!2026" })
    );
    expect(replay.status).toBe(400);
    expect(replay.headers.get("set-cookie")).toBeNull();
    const updated = await prisma.user.findUniqueOrThrow({ where: { id: user.id } });
    expect(verifyPassword(nextPassword, updated.passwordHash)).toBe(true);
    expect(updated.tokenVersion).toBe(user.tokenVersion + 1);
  });

  it("keeps first-time invitation activation working for an account without MFA", async () => {
    const { user } = await createUser();
    const invited = await provisionInvitedUserAtomic({
      workspaceId: user.workspaceId,
      email: `invite-${crypto.randomUUID()}@example.test`,
      name: "Invited auditor",
      role: "AUDITOR",
    });
    if (invited.conflict) throw new Error("Unique invitation fixture unexpectedly conflicted");
    const response = await recoveryPost(
      request("/api/auth/recovery", "POST", { token: invited.rawToken, password: nextPassword })
    );
    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({
      success: true,
      user: { email: invited.user.email, role: "AUDITOR", workspaceId: user.workspaceId },
    });
    expect(response.headers.get("set-cookie")).toContain(`${AUTH_CONSTANTS.SESSION_COOKIE_NAME}=`);
    expect(response.headers.get("set-cookie")).not.toContain("Max-Age=0");
  });

  it("fails closed when MFA is enabled but its secret is unavailable", async () => {
    const { user } = await createUser({ mfa: true, missingSecret: true });
    const response = await sessionPost(
      request("/api/auth/session", "POST", { email: user.email, password: currentPassword })
    );
    expect(response.status).toBe(503);
    expect(await response.json()).not.toHaveProperty("token");
    expect(response.headers.get("set-cookie")).toBeNull();
  });

  it("still requires account verification to repair an enabled MFA configuration", async () => {
    const { user } = await createUser({ mfa: true, missingSecret: true });
    const session = await createSession(user);
    const secret = generateTotpSecret();
    const body = { secret, token: computeTotpToken(secret) };
    const unverified = await totpPost(request("/api/auth/2fa", "POST", body, session));
    expect(unverified.status).toBe(403);
    expect((await prisma.user.findUniqueOrThrow({ where: { id: user.id } })).totpSecret).toBeNull();

    const verified = await totpPost(
      request("/api/auth/2fa", "POST", { ...body, currentPassword }, session)
    );
    expect(verified.status).toBe(200);
    expect((await prisma.user.findUniqueOrThrow({ where: { id: user.id } })).totpSecret).not.toBeNull();
  });
});

describe("Global logout requires a current session", () => {
  it("rejects an individually revoked cookie without invalidating another device", async () => {
    const { user } = await createUser();
    const revokedSession = await createSession(user);
    const currentSession = await createSession(user);
    expect((await sessionDelete(request("/api/auth/session", "DELETE", undefined, revokedSession))).status).toBe(200);

    const response = await sessionDelete(
      request("/api/auth/session?all=true", "DELETE", undefined, revokedSession)
    );
    expect(response.status).toBe(401);
    expect(response.headers.get("set-cookie")).toContain("Max-Age=0");
    expect((await prisma.user.findUniqueOrThrow({ where: { id: user.id } })).tokenVersion).toBe(user.tokenVersion);
    expect((await sessionGet(request("/api/auth/session", "GET", undefined, currentSession))).status).toBe(200);
  });

  it("does not let a previously invalidated cookie revoke a newer login", async () => {
    const { user } = await createUser();
    const oldSession = await createSession(user);
    const firstLogout = await sessionDelete(
      request("/api/auth/session?all=true", "DELETE", undefined, oldSession)
    );
    expect(firstLogout.status).toBe(200);
    const updatedUser = await prisma.user.findUniqueOrThrow({ where: { id: user.id } });
    const newSession = await createSession(updatedUser);

    const replay = await sessionDelete(
      request("/api/auth/session?all=true", "DELETE", undefined, oldSession)
    );
    expect(replay.status).toBe(401);
    expect((await prisma.user.findUniqueOrThrow({ where: { id: user.id } })).tokenVersion).toBe(updatedUser.tokenVersion);
    expect((await sessionGet(request("/api/auth/session", "GET", undefined, newSession))).status).toBe(200);
  });

  it("does not grant global logout to a suspended account or a missing cookie", async () => {
    const { user } = await createUser();
    const token = await createSession(user);
    await prisma.user.update({ where: { id: user.id }, data: { disabled: true } });
    const suspended = await sessionDelete(
      request("/api/auth/session?all=true", "DELETE", undefined, token)
    );
    expect(suspended.status).toBe(401);
    expect((await prisma.user.findUniqueOrThrow({ where: { id: user.id } })).tokenVersion).toBe(user.tokenVersion);
    expect((await sessionDelete(request("/api/auth/session?all=true", "DELETE"))).status).toBe(401);
    expect((await sessionDelete(request("/api/auth/session", "DELETE"))).status).toBe(200);
  });

  it("allows only one concurrent global revocation for the same session version", async () => {
    const { user } = await createUser();
    const token = await createSession(user);
    const responses = await Promise.all([
      sessionDelete(request("/api/auth/session?all=true", "DELETE", undefined, token)),
      sessionDelete(request("/api/auth/session?all=true", "DELETE", undefined, token)),
    ]);
    expect(responses.map((response) => response.status).sort()).toEqual([200, 401]);
    expect((await prisma.user.findUniqueOrThrow({ where: { id: user.id } })).tokenVersion).toBe(user.tokenVersion + 1);
  });
});


describe("Persisted principal scope", () => {
  it("rejects an old workspace session across API authentication, session status and global logout", async () => {
    const { user } = await createUser();
    const { user: other } = await createUser();
    const oldToken = await createSession(user);
    const moved = await prisma.user.update({ where: { id: user.id }, data: { workspaceId: other.workspaceId } });
    expect((await validateRequestAuth(request("/api/targets", "GET", undefined, oldToken))).authenticated).toBe(false);
    expect((await sessionGet(request("/api/auth/session", "GET", undefined, oldToken))).status).toBe(401);
    expect((await sessionDelete(request("/api/auth/session?all=true", "DELETE", undefined, oldToken))).status).toBe(401);
    expect((await prisma.user.findUniqueOrThrow({ where: { id: user.id } })).tokenVersion).toBe(user.tokenVersion);
    const fresh = await createSession(moved);
    expect(await validateRequestAuth(request("/api/targets", "GET", undefined, fresh))).toMatchObject({
      authenticated: true, workspaceId: other.workspaceId,
    });
  });

  it("rejects malformed persisted API-key scope and prevents cross-workspace target reads and deletes", async () => {
    const { user } = await createUser();
    const { user: other } = await createUser();
    const token = crypto.randomUUID();
    const key = await prisma.apiKey.create({ data: {
      name: "Scope regression fixture", prefix: "test", keyHash: crypto.createHash("sha256").update(token).digest("hex"),
      workspaceId: user.workspaceId, role: "ADMIN",
    } });
    const headers = { Authorization: `Bearer ${token}` };
    try {
      const foreign = await prisma.target.create({ data: { workspaceId: other.workspaceId, name: "Foreign fixture", url: "https://foreign.example.test" } });
      const own = await prisma.target.create({ data: { workspaceId: user.workspaceId, name: "Own fixture", url: "https://own.example.test" } });
      const res = await targetsGet(new Request("http://localhost/api/targets", { headers }));
      expect(res.status).toBe(200);
      expect((await res.json()).map((item: { id: string }) => item.id)).toEqual([own.id]);
      expect((await targetsDelete(new Request(`http://localhost/api/targets?id=${foreign.id}`, { method: "DELETE", headers }))).status).toBe(404);
      expect(await prisma.target.findUnique({ where: { id: foreign.id } })).not.toBeNull();
      await prisma.apiKey.update({ where: { id: key.id }, data: { role: "UNKNOWN" } });
      expect((await targetsGet(new Request("http://localhost/api/targets", { headers }))).status).toBe(401);
      await prisma.apiKey.update({ where: { id: key.id }, data: { role: "ADMIN", workspaceId: "" } });
      expect((await targetsGet(new Request("http://localhost/api/targets", { headers }))).status).toBe(401);
    } finally {
      await prisma.apiKey.deleteMany({ where: { id: key.id } });
      await prisma.target.deleteMany({ where: { workspaceId: { in: [user.workspaceId, other.workspaceId] } } });
    }
  });

  it("does not silently fall back to a cookie when explicit Authorization is malformed", async () => {
    const { user } = await createUser();
    const token = await createSession(user);
    const req = new Request("http://localhost/api/targets", { headers: {
      cookie: `${AUTH_CONSTANTS.SESSION_COOKIE_NAME}=${token}`, Authorization: "Basic invalid",
    } });
    expect((await validateRequestAuth(req)).authenticated).toBe(false);
  });
});


describe("Workspace event-stream lifetime", () => {
  it("stops delivering events after individual session revocation", async () => {
    const { user } = await createUser();
    const token = await createSession(user);
    const listenersBefore = systemEventBus.listenerCount("system_event");
    const response = await eventsGet(request("/api/events", "GET", undefined, token));
    expect(response.status).toBe(200);
    const reader = response.body!.getReader();
    try {
      expect(new TextDecoder().decode((await reader.read()).value)).toContain("event: connected");
      broadcastSystemEvent("TARGET_UPDATED", { targetId: "before-revocation" }, user.workspaceId);
      expect(new TextDecoder().decode((await reader.read()).value)).toContain("before-revocation");
      expect((await sessionDelete(request("/api/auth/session", "DELETE", undefined, token))).status).toBe(200);
      broadcastSystemEvent("TARGET_UPDATED", { targetId: "after-revocation" }, user.workspaceId);
      await expect(reader.read()).rejects.toThrow("Workspace event stream closed");
      expect(systemEventBus.listenerCount("system_event")).toBe(listenersBefore);
      expect((await eventsGet(request("/api/events", "GET", undefined, token))).status).toBe(401);
    } finally {
      await reader.cancel().catch(() => undefined);
    }
  });

  it("stops delivering events after the API key is deleted", async () => {
    const { user } = await createUser();
    const token = crypto.randomUUID();
    const key = await prisma.apiKey.create({ data: {
      name: "Event stream regression fixture", prefix: "test", keyHash: crypto.createHash("sha256").update(token).digest("hex"),
      workspaceId: user.workspaceId, role: "AUDITOR",
    } });
    const req = new Request("http://localhost/api/events", { headers: { Authorization: `Bearer ${token}` } });
    const listenersBefore = systemEventBus.listenerCount("system_event");
    const response = await eventsGet(req);
    expect(response.status).toBe(200);
    const reader = response.body!.getReader();
    try {
      expect(new TextDecoder().decode((await reader.read()).value)).toContain("event: connected");
      await prisma.apiKey.delete({ where: { id: key.id } });
      broadcastSystemEvent("TARGET_UPDATED", { targetId: "after-key-deletion" }, user.workspaceId);
      await expect(reader.read()).rejects.toThrow("Workspace event stream closed");
      expect(systemEventBus.listenerCount("system_event")).toBe(listenersBefore);
      expect((await eventsGet(req)).status).toBe(401);
    } finally {
      await reader.cancel().catch(() => undefined);
      await prisma.apiKey.deleteMany({ where: { id: key.id } });
    }
  });
});
