import { describe, it, expect } from "vitest";
import { hashPassword, verifyPassword } from "@/lib/auth/password";
import { validateRequestAuth } from "@/lib/auth/apiKeyValidator";
import { POST as sessionPost } from "@/app/api/auth/session/route";
import { POST as totpPost, GET as totpGet } from "@/app/api/auth/2fa/route";
import { computeTotpToken } from "@/lib/auth/totp";

describe("Phase 1: Persistent Authentication & Credential Security", () => {
  it("securely hashes and verifies passwords using timing-safe scrypt", () => {
    const pwd = "SuperSecretSecOpsPass!2026";
    const hash = hashPassword(pwd);
    expect(hash).toContain(":");
    expect(verifyPassword(pwd, hash)).toBe(true);
    expect(verifyPassword("WrongPassword!", hash)).toBe(false);
  });

  it("strictly rejects header spoofing (sec-fetch-site does NOT bypass auth)", async () => {
    const spoofedReq = new Request("http://localhost:3000/api/targets", {
      headers: {
        "sec-fetch-site": "same-origin",
        referer: "http://localhost:3000/dashboard",
        host: "localhost:3000",
      },
    });

    const result = await validateRequestAuth(spoofedReq);
    expect(result.authenticated).toBe(false);
    expect(result.source).toBe("unauthenticated");
  });

  it("registers new user, rejects duplicates, and enforces password check", async () => {
    const testEmail = `test-engineer-${Date.now()}@veydris.test`;
    const regReq = new Request("http://localhost:3000/api/auth/session", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        action: "register",
        email: testEmail,
        password: "ValidPassword123!",
        name: "Test Auditor",
        role: "AUDITOR",
      }),
    });

    const regRes = await sessionPost(regReq);
    expect(regRes.status).toBe(200);
    const regData = await regRes.json();
    expect(regData.success).toBe(true);
    expect(regData.user.email).toBe(testEmail);
    expect(regData.user.role).toBe("AUDITOR");

    // Duplicate registration rejected
    const dupReq = new Request("http://localhost:3000/api/auth/session", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        action: "register",
        email: testEmail,
        password: "ValidPassword123!",
        name: "Test Auditor",
        role: "AUDITOR",
      }),
    });
    const dupRes = await sessionPost(dupReq);
    expect(dupRes.status).toBe(409);

    // Missing password rejected
    const noPasswordReq = new Request("http://localhost:3000/api/auth/session", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: testEmail,
      }),
    });
    const noPasswordRes = await sessionPost(noPasswordReq);
    expect(noPasswordRes.status).toBe(400);

    // Wrong password rejected
    const failLoginReq = new Request("http://localhost:3000/api/auth/session", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: testEmail,
        password: "IncorrectPassword123!",
      }),
    });

    const failLoginRes = await sessionPost(failLoginReq);
    expect(failLoginRes.status).toBe(401);

    // Correct password succeeds
    const successLoginReq = new Request("http://localhost:3000/api/auth/session", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: testEmail,
        password: "ValidPassword123!",
      }),
    });

    const successLoginRes = await sessionPost(successLoginReq);
    expect(successLoginRes.status).toBe(200);
  });

  it("persists and verifies 2FA TOTP activation", async () => {
    const mfaEmail = `mfa-admin-${Date.now()}@veydris.test`;
    // Register user first
    await sessionPost(
      new Request("http://localhost:3000/api/auth/session", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "register",
          email: mfaEmail,
          password: "AdminPassword123!",
          role: "ADMIN",
        }),
      })
    );

    // Get TOTP secret
    const getRes = await totpGet(new Request(`http://localhost:3000/api/auth/2fa?email=${mfaEmail}`));
    expect(getRes.status).toBe(200);
    const { secret } = await getRes.json();
    expect(secret).toBeDefined();

    // Compute token and verify
    const validCode = computeTotpToken(secret);
    const verifyRes = await totpPost(
      new Request("http://localhost:3000/api/auth/2fa", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: mfaEmail,
          secret,
          token: validCode,
        }),
      })
    );
    expect(verifyRes.status).toBe(200);
    const verifyData = await verifyRes.json();
    expect(verifyData.status).toBe("ACTIVE");

    // Login now requires 2FA code
    const loginNoMfaReq = new Request("http://localhost:3000/api/auth/session", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: mfaEmail,
        password: "AdminPassword123!",
      }),
    });
    const loginNoMfaRes = await sessionPost(loginNoMfaReq);
    const loginNoMfaData = await loginNoMfaRes.json();
    expect(loginNoMfaData.requires2fa).toBe(true);

    // Login with valid TOTP code succeeds
    const loginWithMfaReq = new Request("http://localhost:3000/api/auth/session", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: mfaEmail,
        password: "AdminPassword123!",
        totpCode: computeTotpToken(secret),
      }),
    });
    const loginWithMfaRes = await sessionPost(loginWithMfaReq);
    expect(loginWithMfaRes.status).toBe(200);
  });

  it("enforces Zero-Trust: rejects unknown admin logins without backdoor auto-creation", async () => {
    const unknownAdminReq = new Request("http://localhost:3000/api/auth/session", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: `nonexistent-admin-${Date.now()}@veydris.io`,
        password: "admin123",
      }),
    });
    const res = await sessionPost(unknownAdminReq);
    expect(res.status).toBe(401);
    const data = await res.json();
    expect(data.error).toContain("Invalid credentials");
  });
});
