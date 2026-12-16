import { NextResponse } from "next/server";
import {
  consumeUserRecoveryCodeAtomic,
  countUsers,
  findActiveUserSessionState,
  findUserByEmail,
  findWorkspaceById,
  isSessionJtiRevoked,
  registerUserAtomic,
  revokeAllUserSessionsIfCurrent,
  revokeSessionJti,
} from "@/lib/repositories/userRepository";
import { AUTH_CONSTANTS } from "@/constants";
import { createSignedSessionToken, verifySignedSessionToken } from "@/lib/auth/sessionToken";
import { attachSessionCookie, clearSessionCookie } from "@/lib/auth/sessionCookie";
import { verifyPassword } from "@/lib/auth/password";
import { verifyAndConsumeTotpToken } from "@/lib/auth/totp";
import { verifyAndConsumeRecoveryCode } from "@/lib/auth/recovery";
import { decryptSecretAtRest } from "@/lib/security/secretBox";
import { parseJsonBody } from "@/lib/api/apiResponse";
import { checkRateLimit, getClientIp } from "@/lib/security/rateLimiter";
import { recordAuditEvent } from "@/lib/audit/auditLogger";
import { logger } from "@/lib/logger";

function extractCookieToken(req: Request): string | null {
  const cookieHeader = req.headers.get("cookie");
  const cookiePrefix = `${AUTH_CONSTANTS.SESSION_COOKIE_NAME}=`;
  if (!cookieHeader || !cookieHeader.includes(cookiePrefix)) {
    return null;
  }
  const rawCookie = cookieHeader
    .split(";")
    .map((c) => c.trim())
    .find((c) => c.startsWith(cookiePrefix));
  if (!rawCookie) return null;
  try {
    return decodeURIComponent(rawCookie.slice(cookiePrefix.length));
  } catch {
    return null;
  }
}

const DUMMY_PASSWORD_HASH = "00000000000000000000000000000000:" + "0".repeat(128);
const MAX_PASSWORD_INPUT_LENGTH = 256;

async function handleRegistration(params: {
  req: Request;
  normalizedEmail: string;
  password: unknown;
  name: unknown;
  workspaceName: unknown;
}) {
  const { req, normalizedEmail, password, name, workspaceName } = params;
  if (
    typeof password !== "string" ||
    password.length < AUTH_CONSTANTS.MIN_PASSWORD_LENGTH ||
    password.length > MAX_PASSWORD_INPUT_LENGTH
  ) {
    return NextResponse.json(
      {
        error: `Password must be between ${AUTH_CONSTANTS.MIN_PASSWORD_LENGTH} and ${MAX_PASSWORD_INPUT_LENGTH} characters long.`,
      },
      { status: 400 }
    );
  }

  const txResult = await registerUserAtomic({
    email: normalizedEmail,
    password,
    displayName: (typeof name === "string" && name.trim()) || undefined,
    workspaceName: (typeof workspaceName === "string" && workspaceName.trim()) || undefined,
    allowProductionPublicRegistration:
      process.env.NODE_ENV !== "production" ||
      process.env.ALLOW_PUBLIC_REGISTRATION === "true",
  });

  if (txResult.status !== 200) {
    return NextResponse.json({ error: txResult.error }, { status: txResult.status });
  }
  const { newUser, workspace, isFirstUser } = txResult;

  const token = await createSignedSessionToken({
    uid: newUser.id,
    wid: newUser.workspaceId,
    tv: newUser.tokenVersion,
    email: newUser.email,
    name: newUser.name,
    role: newUser.role,
  });

  const response = NextResponse.json({
    success: true,
    isFirstAdmin: isFirstUser,
    token,
    user: {
      email: newUser.email,
      name: newUser.name,
      role: newUser.role,
      workspaceId: workspace.id,
      workspaceName: workspace.name,
      plan: workspace.plan,
    },
  });
  attachSessionCookie(response, token, req);
  return response;
}

async function verifySecondFactorChallenge(
  user: {
    id: string;
    email: string;
    workspaceId: string;
    totpEnabled: boolean;
    totpSecret: string | null;
    recoveryCodesHash: string | null;
  },
  totpCode: unknown
): Promise<NextResponse | null> {
  if (!user.totpEnabled) {
    return null;
  }
  if (!user.totpSecret) {
    return NextResponse.json(
      { error: "Two-factor authentication is unavailable for this account. Contact your workspace administrator." },
      { status: 503 }
    );
  }
  if (typeof totpCode !== "string" || !totpCode.trim()) {
    return NextResponse.json({
      requires2fa: true,
      email: user.email,
      message: "Two-factor authentication code required",
    });
  }

  const trimmedCode = totpCode.trim();
  const isTotpValid = verifyAndConsumeTotpToken(
    `2fa_login:${user.id}`,
    trimmedCode,
    decryptSecretAtRest(user.totpSecret)
  );
  if (isTotpValid) {
    return null;
  }

  const recovery = verifyAndConsumeRecoveryCode(user.recoveryCodesHash, trimmedCode);
  if (!recovery.matched) {
    return NextResponse.json(
      { error: "Invalid two-factor authentication or recovery code" },
      { status: 401 }
    );
  }

  const consumed = await consumeUserRecoveryCodeAtomic(
    user.id,
    user.recoveryCodesHash,
    recovery.remainingHashesJson
  );
  if (!consumed) {
    return NextResponse.json(
      { error: "Recovery code already redeemed. Please retry with another code." },
      { status: 401 }
    );
  }

  await recordAuditEvent({
    workspaceId: user.workspaceId,
    actor: user.email,
    action: "MFA_RECOVERY_CODE_USED",
    severity: "WARNING",
    details: { email: user.email },
  });
  return null;
}

export async function POST(req: Request) {
  try {
    const parsedBody = await parseJsonBody<Record<string, unknown>>(req);
    if (!parsedBody.ok) return parsedBody.response;
    const { email, password, name, workspaceName, action, totpCode } = parsedBody.data;

    if (!email || typeof email !== "string" || !email.includes("@")) {
      return NextResponse.json({ error: "A valid email address is required" }, { status: 400 });
    }

    const normalizedEmail = email.toLowerCase().trim();
    const clientIp = getClientIp(req);
    const rl = checkRateLimit(`auth_${clientIp}_${normalizedEmail}`, 15, 60000);
    const accountRl = checkRateLimit(`auth_acct_${normalizedEmail}`, 30, 60000);
    if (!rl.allowed || !accountRl.allowed) {
      const retryAfter = Math.max(rl.resetSeconds, accountRl.resetSeconds);
      return NextResponse.json(
        { error: `Too many authentication attempts. Try again in ${retryAfter}s.` },
        { status: 429, headers: { "Retry-After": String(retryAfter) } }
      );
    }

    if (action === "register") {
      return handleRegistration({ req, normalizedEmail, password, name, workspaceName });
    }

    if (!password || typeof password !== "string" || password.length > MAX_PASSWORD_INPUT_LENGTH) {
      return NextResponse.json(
        { error: "A valid password is required" },
        { status: 400 }
      );
    }

    const user = await findUserByEmail(normalizedEmail);
    const isPasswordValid = verifyPassword(password, user?.passwordHash || DUMMY_PASSWORD_HASH);
    if (!user || !isPasswordValid) {
      return NextResponse.json(
        { error: "Invalid credentials: email or password incorrect" },
        { status: 401 }
      );
    }

    if (user.disabled) {
      return NextResponse.json(
        { error: "Account suspended: contact your workspace administrator to restore access." },
        { status: 403 }
      );
    }

    const challengeResponse = await verifySecondFactorChallenge(user, totpCode);
    if (challengeResponse) {
      return challengeResponse;
    }

    const token = await createSignedSessionToken({
      uid: user.id,
      wid: user.workspaceId,
      tv: user.tokenVersion,
      email: user.email,
      name: user.name,
      role: user.role,
    });

    const workspace = await findWorkspaceById(user.workspaceId);

    const response = NextResponse.json({
      success: true,
      token,
      user: {
        email: user.email,
        name: user.name,
        role: user.role,
        workspaceId: user.workspaceId,
        workspaceName: workspace?.name || "Security Workspace",
        plan: workspace?.plan || "FREE",
      },
    });
    attachSessionCookie(response, token, req);
    return response;
  } catch {
    return NextResponse.json({ error: "Failed to generate session" }, { status: 500 });
  }
}

async function unauthenticatedSessionResponse(
  req: Request,
  clearCookie: boolean,
  publicRegistrationEnabled: boolean,
  bootstrapMode = false
) {
  const userCount = await countUsers();
  const res = NextResponse.json(
    {
      authenticated: false,
      setupRequired: userCount === 0,
      publicRegistrationEnabled,
    },
    { status: bootstrapMode ? 200 : 401 }
  );
  if (clearCookie) clearSessionCookie(res, req);
  return res;
}

export async function GET(req: Request) {
  try {
    const publicRegistrationEnabled =
      process.env.NODE_ENV !== "production" ||
      process.env.ALLOW_PUBLIC_REGISTRATION === "true";
    const bootstrapMode = new URL(req.url).searchParams.get("bootstrap") === "1";

    const token = extractCookieToken(req);
    const result = await verifySignedSessionToken(token);
    if (!result.valid || !result.user || (await isSessionJtiRevoked(result.user.jti))) {
      return unauthenticatedSessionResponse(req, Boolean(token), publicRegistrationEnabled, bootstrapMode);
    }

    const dbUser = await findActiveUserSessionState({
      uid: result.user.uid,
      email: result.user.email,
    });
    const isRevokedOrDisabled =
      ((Boolean(result.user.uid) || process.env.NODE_ENV === "production") && !dbUser) ||
      Boolean(dbUser?.disabled) ||
      (dbUser !== null && typeof result.user.tv === "number" && dbUser.tokenVersion !== result.user.tv);

    if (isRevokedOrDisabled) {
      return unauthenticatedSessionResponse(req, true, publicRegistrationEnabled, bootstrapMode);
    }

    const workspace = dbUser ? await findWorkspaceById(dbUser.workspaceId) : null;

    return NextResponse.json({
      authenticated: true,
      publicRegistrationEnabled,
      user: dbUser
        ? {
            email: dbUser.email,
            name: dbUser.name,
            role: dbUser.role,
            workspaceId: dbUser.workspaceId,
            workspaceName: workspace?.name || "Security Workspace",
            plan: workspace?.plan || "FREE",
          }
        : {
            ...result.user,
            workspaceId: result.user.wid || AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID,
            workspaceName: "Security Workspace",
            plan: "FREE",
          },
    });
  } catch {
    return NextResponse.json({ error: "Failed to validate session" }, { status: 500 });
  }
}

async function revokeLogoutSessions(
  req: Request,
  token: string | null,
  revokeAllDevices: boolean
): Promise<NextResponse | null> {
  const result = await verifySignedSessionToken(token);
  if (!result.valid || !result.user) {
    return revokeAllDevices ? logoutErrorResponse(req, "A current session is required to log out all devices.", 401) : null;
  }

  if (revokeAllDevices) {
    const { uid, jti, tv } = result.user;
    try {
      if (
        !uid || !jti || typeof tv !== "number" || !Number.isSafeInteger(tv) || tv < 0 ||
        (await isSessionJtiRevoked(jti)) ||
        !(await revokeAllUserSessionsIfCurrent(uid, tv))
      ) {
        return logoutErrorResponse(req, "A current session is required to log out all devices.", 401);
      }
      return null;
    } catch (err) {
      logger.error("Failed to revoke sessions across all devices", { error: err, uid });
      return logoutErrorResponse(req, "Failed to revoke sessions across all devices", 503);
    }
  }

  if (result.user.jti) {
    try {
      await revokeSessionJti(result.user.jti, new Date(result.user.exp));
    } catch (err) {
      logger.error("Failed to revoke session JTI during logout", { error: err, jti: result.user.jti });
      return logoutErrorResponse(req, "Failed to revoke session", 503);
    }
  }
  return null;
}

function logoutErrorResponse(req: Request, error: string, status: number): NextResponse {
  const response = NextResponse.json({ error }, { status });
  clearSessionCookie(response, req);
  return response;
}

export async function DELETE(req: Request) {
  try {
    const token = extractCookieToken(req);
    const revokeAllDevices = new URL(req.url).searchParams.get("all") === "true";

    const errResponse = await revokeLogoutSessions(req, token, revokeAllDevices);
    if (errResponse) return errResponse;

    const response = NextResponse.json({
      success: true,
      revokedAllDevices: revokeAllDevices,
      message: revokeAllDevices
        ? "Logged out from all active devices"
        : "Logged out successfully",
    });
    clearSessionCookie(response, req);
    return response;
  } catch {
    return NextResponse.json({ error: "Failed to clear session" }, { status: 500 });
  }
}
