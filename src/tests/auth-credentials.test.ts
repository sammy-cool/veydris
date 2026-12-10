import { describe, it, expect } from "vitest";
import { hashPassword, verifyPassword } from "@/lib/auth/password";
import { validateRequestAuth } from "@/lib/auth/apiKeyValidator";
import { createSignedSessionToken } from "@/lib/auth/sessionToken";
import {
  POST as sessionPost,
  GET as sessionGet,
  DELETE as sessionDelete,
} from "@/app/api/auth/session/route";
import { POST as totpPost, GET as totpGet } from "@/app/api/auth/2fa/route";
import { GET as recoveryGet, POST as recoveryPost } from "@/app/api/auth/recovery/route";
import { GET as keysGet, POST as keysPost } from "@/app/api/keys/route";
import { GET as targetsGet, POST as targetsPost } from "@/app/api/targets/route";
import {
  GET as teamGet,
  POST as teamPost,
  PATCH as teamPatch,
  DELETE as teamDelete,
} from "@/app/api/settings/team/route";
import { prisma } from "@/lib/db/prisma";
import { computeTotpToken, generateTotpSecret } from "@/lib/auth/totp";
import { runCli } from "@/cli/index";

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
    expect(regData.user.role).toBe("ADMIN");
    expect(typeof regData.user.workspaceId).toBe("string");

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

  it("persists and verifies 2FA TOTP activation and rejects unauthenticated/cross-account tampering", async () => {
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
        }),
      })
    );

    const userSession = await createSignedSessionToken({ email: mfaEmail, role: "AUDITOR" });
    const otherSession = await createSignedSessionToken({ email: "other-user@veydris.test", role: "AUDITOR" });

    // Unauthenticated TOTP provisioning rejected with 401
    const unauthGetRes = await totpGet(new Request(`http://localhost:3000/api/auth/2fa?email=${mfaEmail}`));
    expect(unauthGetRes.status).toBe(401);

    // Get TOTP secret with authenticated session
    const getRes = await totpGet(
      new Request(`http://localhost:3000/api/auth/2fa?email=${mfaEmail}`, {
        headers: { cookie: `veydris_session=${userSession}` },
      })
    );
    expect(getRes.status).toBe(200);
    const { secret } = await getRes.json();
    expect(secret).toBeDefined();

    // Cross-account 2FA tampering rejected with 403
    const validCode = computeTotpToken(secret);
    const crossRes = await totpPost(
      new Request("http://localhost:3000/api/auth/2fa", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          cookie: `veydris_session=${otherSession}`,
        },
        body: JSON.stringify({
          email: mfaEmail,
          secret,
          token: validCode,
        }),
      })
    );
    expect(crossRes.status).toBe(403);

    // Compute token and verify with owner's session
    const verifyRes = await totpPost(
      new Request("http://localhost:3000/api/auth/2fa", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          cookie: `veydris_session=${userSession}`,
        },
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

    // Overwriting an active 2FA secret without currentPassword or currentToken is rejected (API-05)
    const unverifiedRotateRes = await totpPost(
      new Request("http://localhost:3000/api/auth/2fa", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          cookie: `veydris_session=${userSession}`,
        },
        body: JSON.stringify({
          email: mfaEmail,
          secret,
          token: computeTotpToken(secret),
        }),
      })
    );
    expect(unverifiedRotateRes.status).toBe(403);

    // Replaying the same activation secret + token inside the same 30s window is rejected (even with currentPassword)
    const replaySameRes = await totpPost(
      new Request("http://localhost:3000/api/auth/2fa", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          cookie: `veydris_session=${userSession}`,
        },
        body: JSON.stringify({
          email: mfaEmail,
          secret,
          token: validCode,
          currentPassword: "AdminPassword123!",
        }),
      })
    );
    expect(replaySameRes.status).toBe(401);

    // Rotating an active 2FA secret to a fresh secret with valid currentPassword succeeds
    const rotatedSecret = generateTotpSecret();
    const verifiedRotateRes = await totpPost(
      new Request("http://localhost:3000/api/auth/2fa", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          cookie: `veydris_session=${userSession}`,
        },
        body: JSON.stringify({
          email: mfaEmail,
          secret: rotatedSecret,
          token: computeTotpToken(rotatedSecret),
          currentPassword: "AdminPassword123!",
        }),
      })
    );
    expect(verifiedRotateRes.status).toBe(200);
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

  it("enforces least-privilege scoped API keys and rejects expired API keys", async () => {
    const adminToken = await createSignedSessionToken({
      email: "keys-admin@veydris.test",
      role: "ADMIN",
    });

    const createRes = await keysPost(
      new Request("http://localhost:3000/api/keys", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          cookie: `veydris_session=${adminToken}`,
        },
        body: JSON.stringify({
          name: "Read-Only Compliance Pipeline",
          role: "AUDITOR",
          expiresInDays: 30,
        }),
      })
    );
    expect(createRes.status).toBe(201);
    const createdKey = await createRes.json();
    expect(createdKey.role).toBe("AUDITOR");
    expect(createdKey.expiresAt).toBeTruthy();

    // Scoped AUDITOR key can read targets
    const readRes = await targetsGet(
      new Request("http://localhost:3000/api/targets", {
        headers: { Authorization: `Bearer ${createdKey.token}` },
      })
    );
    expect(readRes.status).toBe(200);

    // Scoped AUDITOR key is forbidden from mutating targets (403)
    const writeRes = await targetsPost(
      new Request("http://localhost:3000/api/targets", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${createdKey.token}`,
        },
        body: JSON.stringify({ name: "Blocked", url: "https://example.com" }),
      })
    );
    expect(writeRes.status).toBe(403);

    // Force expiration in DB -> key rejected with 401
    await prisma.apiKey.update({
      where: { id: createdKey.id },
      data: { expiresAt: new Date(Date.now() - 60_000) },
    });
    const expiredRead = await targetsGet(
      new Request("http://localhost:3000/api/targets", {
        headers: { Authorization: `Bearer ${createdKey.token}` },
      })
    );
    expect(expiredRead.status).toBe(401);

    await prisma.apiKey.delete({ where: { id: createdKey.id } }).catch(() => {});
  });

  it("revokes individual session jti on logout and invalidates all devices on global revocation / recovery", async () => {
    const email = `revoke-test-${Date.now()}@veydris.io`;
    await sessionPost(
      new Request("http://localhost:3000/api/auth/session", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "register",
          email,
          password: "InitialPassword123!",
          name: "Revoke Test",
        }),
      })
    );

    // Issue two independent logins (Desktop & Mobile)
    const loginARes = await sessionPost(
      new Request("http://localhost:3000/api/auth/session", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password: "InitialPassword123!" }),
      })
    );
    const loginBRes = await sessionPost(
      new Request("http://localhost:3000/api/auth/session", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password: "InitialPassword123!" }),
      })
    );
    const { token: tokenA } = await loginARes.json();
    const { token: tokenB } = await loginBRes.json();

    // Logout device A -> revokes tokenA's jti immediately, device B still works
    const logoutARes = await sessionDelete(
      new Request("http://localhost:3000/api/auth/session", {
        method: "DELETE",
        headers: { cookie: `veydris_session=${tokenA}` },
      })
    );
    expect(logoutARes.status).toBe(200);

    const checkA = await sessionGet(
      new Request("http://localhost:3000/api/auth/session", {
        headers: { cookie: `veydris_session=${tokenA}` },
      })
    );
    expect(checkA.status).toBe(401);

    const checkB = await sessionGet(
      new Request("http://localhost:3000/api/auth/session", {
        headers: { cookie: `veydris_session=${tokenB}` },
      })
    );
    expect(checkB.status).toBe(200);

    // Global logout (?all=true) bumps tokenVersion -> invalidates device B too
    await sessionDelete(
      new Request("http://localhost:3000/api/auth/session?all=true", {
        method: "DELETE",
        headers: { cookie: `veydris_session=${tokenB}` },
      })
    );

    const checkBPostAll = await sessionGet(
      new Request("http://localhost:3000/api/auth/session", {
        headers: { cookie: `veydris_session=${tokenB}` },
      })
    );
    expect(checkBPostAll.status).toBe(401);

    await prisma.user.deleteMany({ where: { email } });
  });

  it("provisions real RBAC teammates via invite tokens, supports role updates/suspension, 2FA backup codes, and CLI break-glass recovery", async () => {
    const adminToken = await createSignedSessionToken({
      email: "workspace-admin@veydris.test",
      role: "ADMIN",
    });
    const uniqueEmail = `teammate-${Date.now()}@veydris.io`;

    // 1. Admin provisions a real OPERATOR teammate via /api/settings/team
    const inviteRes = await teamPost(
      new Request("http://localhost:3000/api/settings/team", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          cookie: `veydris_session=${adminToken}`,
        },
        body: JSON.stringify({
          name: "Ops Teammate",
          email: uniqueEmail,
          role: "OPERATOR",
        }),
      })
    );
    expect(inviteRes.status).toBe(201);
    const inviteData = await inviteRes.json();
    expect(inviteData.member.role).toBe("OPERATOR");
    expect(inviteData.inviteUrl).toContain("/reset-password?token=");

    const rawInviteToken = new URL(`http://localhost:3000${inviteData.inviteUrl}`).searchParams.get("token")!;

    // 2. Teammate verifies and redeems invite token to set password
    const inspectRes = await recoveryGet(
      new Request(`http://localhost:3000/api/auth/recovery?token=${encodeURIComponent(rawInviteToken)}`)
    );
    expect(inspectRes.status).toBe(200);
    const inspectJson = await inspectRes.json();
    expect(inspectJson.email).toBe(uniqueEmail);
    expect(inspectJson.purpose).toBe("INVITE");

    const activateRes = await recoveryPost(
      new Request("http://localhost:3000/api/auth/recovery", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: rawInviteToken, password: "TeammatePassword123!" }),
      })
    );
    expect(activateRes.status).toBe(200);
    const activateData = await activateRes.json();
    expect(activateData.user.role).toBe("OPERATOR");

    // Reusing consumed token must fail
    const reuseRes = await recoveryPost(
      new Request("http://localhost:3000/api/auth/recovery", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: rawInviteToken, password: "AnotherPassword123!" }),
      })
    );
    expect(reuseRes.status).toBe(400);

    // 3. Teammate enrolls 2FA and receives 8 single-use recovery backup codes
    const loginRes = await sessionPost(
      new Request("http://localhost:3000/api/auth/session", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: uniqueEmail, password: "TeammatePassword123!" }),
      })
    );
    const { token: teammateToken } = await loginRes.json();

    const mfaGetRes = await totpGet(
      new Request(`http://localhost:3000/api/auth/2fa?email=${encodeURIComponent(uniqueEmail)}`, {
        headers: { cookie: `veydris_session=${teammateToken}` },
      })
    );
    const { secret } = await mfaGetRes.json();

    const mfaActRes = await totpPost(
      new Request("http://localhost:3000/api/auth/2fa", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          cookie: `veydris_session=${teammateToken}`,
        },
        body: JSON.stringify({
          email: uniqueEmail,
          secret,
          token: computeTotpToken(secret),
        }),
      })
    );
    expect(mfaActRes.status).toBe(200);
    const mfaActJson = await mfaActRes.json();
    expect(Array.isArray(mfaActJson.recoveryCodes)).toBe(true);
    expect(mfaActJson.recoveryCodes).toHaveLength(8);

    // Log in using single-use backup code -> succeeds once, fails on replay
    const backupCode = mfaActJson.recoveryCodes[0];
    const backupLoginOk = await sessionPost(
      new Request("http://localhost:3000/api/auth/session", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: uniqueEmail,
          password: "TeammatePassword123!",
          totpCode: backupCode,
        }),
      })
    );
    expect(backupLoginOk.status).toBe(200);

    const backupLoginReplay = await sessionPost(
      new Request("http://localhost:3000/api/auth/session", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: uniqueEmail,
          password: "TeammatePassword123!",
          totpCode: backupCode,
        }),
      })
    );
    expect(backupLoginReplay.status).toBe(401);

    // 4. Admin lists team -> sees real provisioned user, updates role & suspends -> session blocked
    const teamListRes = await teamGet(
      new Request("http://localhost:3000/api/settings/team", {
        headers: { cookie: `veydris_session=${adminToken}` },
      })
    );
    expect(teamListRes.status).toBe(200);
    const teamList = await teamListRes.json();
    expect(teamList.some((u: { email: string }) => u.email === uniqueEmail)).toBe(true);

    const suspendRes = await teamPatch(
      new Request("http://localhost:3000/api/settings/team", {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          cookie: `veydris_session=${adminToken}`,
        },
        body: JSON.stringify({
          userId: inviteData.member.id,
          action: "toggle_disabled",
          disabled: true,
        }),
      })
    );
    expect(suspendRes.status).toBe(200);

    const suspendedAuthCheck = await sessionGet(
      new Request("http://localhost:3000/api/auth/session", {
        headers: { cookie: `veydris_session=${teammateToken}` },
      })
    );
    expect(suspendedAuthCheck.status).toBe(401);

    // 5. CLI break-glass recover-admin resets password & disables lost 2FA cleanly
    const cliResult = await runCli([
      "recover-admin",
      "--email",
      uniqueEmail,
      "--password",
      "BreakGlassPass999!",
      "--disable-2fa",
    ]);
    expect(cliResult.exitCode).toBe(0);
    expect(cliResult.output).toContain("2FA active: false");

    const postRecoveryLogin = await sessionPost(
      new Request("http://localhost:3000/api/auth/session", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: uniqueEmail,
          password: "BreakGlassPass999!",
        }),
      })
    );
    expect(postRecoveryLogin.status).toBe(200);

    const delRes = await teamDelete(
      new Request(`http://localhost:3000/api/settings/team?id=${inviteData.member.id}`, {
        method: "DELETE",
        headers: { cookie: `veydris_session=${adminToken}` },
      })
    );
    expect(delRes.status).toBe(200);
  }, 60_000);

  it("defaults newly created ApiKey rows to least-privilege OPERATOR and exposes publicRegistrationEnabled on session status", async () => {
    const rawKey = await prisma.apiKey.create({
      data: {
        name: "Default Least-Privilege Check",
        prefix: "vyd_lp...",
        keyHash: `lp-${Date.now()}`,
      },
    });
    expect(rawKey.role).toBe("OPERATOR");

    const adminEmail = `keys-check-${Date.now()}@veydris.test`;
    const adminUser = await prisma.user.create({
      data: {
        email: adminEmail,
        name: "Keys Check Admin",
        role: "ADMIN",
        passwordHash: hashPassword("AdminKeysCheck!123"),
      },
    });
    const adminToken = await createSignedSessionToken({
      uid: adminUser.id,
      tv: adminUser.tokenVersion,
      email: adminUser.email,
      name: adminUser.name,
      role: "ADMIN",
    });
    const keysRes = await keysGet(
      new Request("http://localhost:3000/api/keys", {
        headers: { cookie: `veydris_session=${adminToken}` },
      })
    );
    expect(keysRes.status).toBe(200);
    const keysList = (await keysRes.json()) as Array<{ id: string; role: string }>;
    const matched = keysList.find((k) => k.id === rawKey.id);
    expect(matched?.role).toBe("OPERATOR");

    await prisma.apiKey.delete({ where: { id: rawKey.id } });
    await prisma.user.delete({ where: { id: adminUser.id } });

    const sessionRes = await sessionGet(new Request("http://localhost:3000/api/auth/session"));
    const sessionJson = await sessionRes.json();
    expect(typeof sessionJson.publicRegistrationEnabled).toBe("boolean");
  });

  it("isolates targets and API keys cleanly across separate public self-registered workspaces", async () => {
    const emailA = `tenant-a-${Date.now()}@veydris.test`;
    const emailB = `tenant-b-${Date.now()}@veydris.test`;

    const regA = await sessionPost(
      new Request("http://localhost:3000/api/auth/session", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "register",
          email: emailA,
          password: "TenantAPassword!2026",
          name: "Founder A",
          workspaceName: "Alpha Security",
        }),
      })
    );
    expect(regA.status).toBe(200);
    const dataA = await regA.json();

    const regB = await sessionPost(
      new Request("http://localhost:3000/api/auth/session", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "register",
          email: emailB,
          password: "TenantBPassword!2026",
          name: "Founder B",
          workspaceName: "Beta Security",
        }),
      })
    );
    expect(regB.status).toBe(200);
    const dataB = await regB.json();

    expect(dataA.user.role).toBe("ADMIN");
    expect(dataB.user.role).toBe("ADMIN");
    expect(dataA.user.workspaceId).not.toBe(dataB.user.workspaceId);

    // Both independent tenants can add the same domain URL without unique-constraint collisions
    const targetResA = await targetsPost(
      new Request("http://localhost:3000/api/targets", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          cookie: `veydris_session=${dataA.token}`,
        },
        body: JSON.stringify({ name: "Example Alpha", url: "https://example.com" }),
      })
    );
    expect(targetResA.status).toBe(201);
    const targetA = await targetResA.json();

    const targetResB = await targetsPost(
      new Request("http://localhost:3000/api/targets", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          cookie: `veydris_session=${dataB.token}`,
        },
        body: JSON.stringify({ name: "Example Beta", url: "https://example.com" }),
      })
    );
    expect(targetResB.status).toBe(201);
    const targetB = await targetResB.json();
    expect(targetA.id).not.toBe(targetB.id);

    // Tenant B ONLY lists Tenant B's targets and cannot see Tenant A's target
    const listB = await targetsGet(
      new Request("http://localhost:3000/api/targets", {
        headers: { cookie: `veydris_session=${dataB.token}` },
      })
    );
    expect(listB.status).toBe(200);
    const itemsB = (await listB.json()) as Array<{ id: string }>;
    expect(itemsB.some((t) => t.id === targetB.id)).toBe(true);
    expect(itemsB.some((t) => t.id === targetA.id)).toBe(false);

    // Cleanup temporary tenant records
    await prisma.target.deleteMany({ where: { id: { in: [targetA.id, targetB.id] } } });
    await prisma.user.deleteMany({ where: { email: { in: [emailA, emailB] } } });
    await prisma.workspace.deleteMany({
      where: { id: { in: [dataA.user.workspaceId, dataB.user.workspaceId] } },
    });
  });
});
