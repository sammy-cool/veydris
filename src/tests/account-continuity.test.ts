import { afterEach, expect, it, vi } from "vitest";
import * as session from "@/app/api/auth/session/route";
import * as recovery from "@/app/api/auth/recovery/route";
import * as secondFactor from "@/app/api/auth/2fa/route";
import * as identity from "@/lib/auth/apiKeyValidator";
import * as users from "@/lib/repositories/userRepository";
import * as limiter from "@/lib/security/rateLimiter";
import * as tokens from "@/lib/auth/sessionToken";

const member = { authenticated: true, source: "internal_session", userRole: "OPERATOR",
  userEmail: "reviewer@example.test", userId: "reviewer", workspaceId: "orders" } as const;
const state = { id: member.userId, disabled: false, workspaceId: member.workspaceId, passwordHash: crypto.randomUUID(),
  totpEnabled: true, totpSecret: "private-seed", recoveryCodesHash: null, tokenVersion: 0 };
const failure = new Error("private-database-detail");
const request = (path: string, body?: object) => new Request("https://app.invalid/api/auth/" + path, body ? {
  method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
} : {});
const denied = { allowed: false, remaining: 0, resetSeconds: 13 };
const accepted = { allowed: true, remaining: 1, resetSeconds: 4 };
afterEach(() => vi.restoreAllMocks());

it.each([["[]", 0], ['["private-hash","other"]', 2], ["{}", 0], ["broken", 0], [null, 0]] as const)(
  "returns only remaining count for stored recovery state %s", async (recoveryCodesHash, count) => {
    vi.spyOn(identity, "validateRequestAuth").mockResolvedValue(member);
    vi.spyOn(users, "findUserTwoFactorAuthState").mockResolvedValue({ ...state, recoveryCodesHash });
    const response = await secondFactor.GET(request("2fa?status=true"));
    expect(await response.json()).toEqual({ success: true, totpEnabled: true, remainingRecoveryCodes: count });
  },
);
it("does not disclose another member's configuration to a non-admin", async () => {
  vi.spyOn(identity, "validateRequestAuth").mockResolvedValue(member);
  const read = vi.spyOn(users, "findUserTwoFactorAuthState").mockResolvedValue(state);
  expect((await secondFactor.GET(request("2fa?status=true&email=other@example.test"))).status).toBe(403);
  expect((await secondFactor.POST(request("2fa", { email: "other@example.test" }))).status).toBe(403);
  expect(read).not.toHaveBeenCalled();
});
it("distinguishes unknown members and foreign workspaces on admin status reads", async () => {
  vi.spyOn(identity, "validateRequestAuth").mockResolvedValue({ ...member, userRole: "ADMIN" });
  vi.spyOn(users, "findUserTwoFactorAuthState").mockResolvedValueOnce(null)
    .mockResolvedValueOnce({ ...state, workspaceId: "outside" });
  for (const code of [404, 403]) {
    const response = await secondFactor.GET(request("2fa?status=true&email=other@example.test"));
    expect(response.status).toBe(code);
    expect(await response.text()).not.toContain("private-");
  }
});
it("rejects unbound identities and suspended accounts before any activation", async () => {
  const auth = vi.spyOn(identity, "validateRequestAuth").mockResolvedValue({ ...member, userEmail: undefined });
  const write = vi.spyOn(users, "activateUserTotpSecret");
  expect((await secondFactor.GET(request("2fa"))).status).toBe(400);
  expect((await secondFactor.POST(request("2fa", {}))).status).toBe(400);
  auth.mockResolvedValue(member);
  expect((await secondFactor.POST(request("2fa", { token: " " }))).status).toBe(400);
  vi.spyOn(users, "findUserTwoFactorAuthState").mockResolvedValue({ ...state, disabled: true });
  expect((await secondFactor.POST(request("2fa", { token: "fixture", secret: "fixture" }))).status).toBe(403);
  expect(write).not.toHaveBeenCalled();
});

it.each([true, false])("respects the longer sign-in cooldown when account-limited is %s", async account => {
  vi.spyOn(limiter, "checkRateLimit").mockReturnValueOnce(account ? accepted : denied)
    .mockReturnValueOnce(account ? denied : accepted);
  const response = await session.POST(request("session", { email: member.userEmail }));
  expect(response.status).toBe(429);
  expect(response.headers.get("Retry-After")).toBe("13");
  expect(response.headers.has("set-cookie")).toBe(false);
});
it("rejects incomplete registration before creating a user and contains rejected database promises", async () => {
  const create = vi.spyOn(users, "registerUserAtomic").mockRejectedValue(failure);
  const body = { action: "register", email: member.userEmail };
  expect((await session.POST(request("session", { email: "bad" }))).status).toBe(400);
  expect((await session.POST(request("session", body))).status).toBe(400);
  expect(create).not.toHaveBeenCalled();
  const response = await session.POST(request("session", { ...body, password: "Test-fixture-only-123!" }));
  expect(response.status).toBe(500);
  expect(response.headers.has("set-cookie")).toBe(false);
  expect(await response.text()).not.toContain(failure.message);
});
it.each([false, true])("clears the local cookie without claiming revocation on a storage failure, all=%s", async all => {
  vi.spyOn(tokens, "verifySignedSessionToken").mockResolvedValue({ valid: true, user: {
    email: member.userEmail, uid: member.userId, wid: member.workspaceId, name: "Reviewer", role: "OPERATOR",
    tv: 0, jti: "test-session", exp: Date.now() + 60000,
  } });
  vi.spyOn(users, "isSessionJtiRevoked").mockResolvedValue(false);
  vi.spyOn(users, "revokeSessionJti").mockRejectedValue(failure);
  vi.spyOn(users, "revokeAllUserSessionsIfCurrent").mockRejectedValue(failure);
  const response = await session.DELETE(new Request("https://app.invalid/api/auth/session?all=" + all, { method: "DELETE" }));
  expect(response.status).toBe(503);
  expect(response.headers.get("set-cookie")).toMatch(/Max-Age=0|Expires=Thu, 01 Jan 1970/i);
  expect(await response.text()).not.toContain(failure.message);
});
it("does not return a signed-in profile after a verifier outage", async () => {
  vi.spyOn(tokens, "verifySignedSessionToken").mockRejectedValue(failure);
  for (const method of ["GET", "DELETE"] as const) {
    const response = await session[method](new Request("https://app.invalid/api/auth/session", { method }));
    expect(response.status).toBe(500);
    expect(await response.json()).toEqual({ error: expect.any(String) });
  }
});
it("rejects incomplete or expired recovery submissions and contains storage failures", async () => {
  const inspect = vi.spyOn(users, "inspectPasswordResetToken").mockResolvedValueOnce(null).mockRejectedValue(failure);
  const redeem = vi.spyOn(users, "consumePasswordResetTokenAndSetPassword").mockRejectedValue(failure);
  expect((await recovery.GET(request("recovery"))).status).toBe(400);
  expect(inspect).not.toHaveBeenCalled();
  expect((await recovery.GET(request("recovery?token=expired"))).status).toBe(404);
  expect((await recovery.GET(request("recovery?token=unavailable"))).status).toBe(500);
  for (const body of [{}, { token: "fixture", password: "short" }, { token: "fixture", password: "a".repeat(257) }]) {
    expect((await recovery.POST(request("recovery", body))).status).toBe(400);
  }
  expect(redeem).not.toHaveBeenCalled();
  const result = await recovery.POST(request("recovery", { token: "fixture", password: "Test-only-12345!" }));
  expect(result.status).toBe(500);
  expect(result.headers.has("set-cookie")).toBe(false);
  expect(await result.text()).not.toContain(failure.message);
});
it("returns the limiter delay before either recovery operation", async () => {
  vi.spyOn(limiter, "checkRateLimit").mockReturnValue(denied);
  for (const response of [await recovery.GET(request("recovery")), await recovery.POST(request("recovery", {}))]) {
    expect(response.status).toBe(429);
    expect(response.headers.get("Retry-After")).toBe("13");
  }
});
