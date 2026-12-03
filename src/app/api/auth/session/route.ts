import { NextResponse } from "next/server";
import {
  countUsers,
  findActiveUserSessionState,
  findUserByEmail,
  findWorkspaceById,
  incrementUserTokenVersion,
  isSessionJtiRevoked,
  registerUserAtomic,
  revokeSessionJti,
  updateUserRecoveryCodesHash,
} from "@/lib/repositories/userRepository";
import { AUTH_CONSTANTS } from "@/constants";
import { createSignedSessionToken, verifySignedSessionToken } from "@/lib/auth/sessionToken";
import { verifyPassword } from "@/lib/auth/password";
import { verifyTotpToken } from "@/lib/auth/totp";
import { verifyAndConsumeRecoveryCode } from "@/lib/auth/recovery";
import { decryptSecretAtRest } from "@/lib/security/secretBox";
import { parseJsonBody } from "@/lib/api/apiResponse";
import { checkRateLimit, getClientIp } from "@/lib/security/rateLimiter";
import { recordAuditEvent } from "@/lib/audit/auditLogger";

function extractCookieToken(req: Request): string | null {
  const cookieHeader = req.headers.get("cookie") || "";
  const match = cookieHeader.match(new RegExp(`${AUTH_CONSTANTS.SESSION_COOKIE_NAME}=([^;]+)`));
  if (!match?.[1]) return null;
  try {
    return decodeURIComponent(match[1]);
  } catch {
    return null;
  }
}

function attachSessionCookie(response: NextResponse, token: string): void {
  response.cookies.set(AUTH_CONSTANTS.SESSION_COOKIE_NAME, token, {
    path: "/",
    maxAge: AUTH_CONSTANTS.SESSION_MAX_AGE_SECONDS,
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
  });
}

function clearSessionCookie(response: NextResponse): void {
  response.cookies.set(AUTH_CONSTANTS.SESSION_COOKIE_NAME, "", {
    path: "/",
    maxAge: 0,
    expires: new Date(0),
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
  });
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
    if (!rl.allowed) {
      return NextResponse.json(
        { error: `Too many authentication attempts. Try again in ${rl.resetSeconds}s.` },
        { status: 429, headers: { "Retry-After": String(rl.resetSeconds) } }
      );
    }

    // 1. Handle Registration (First-ever Super-Admin OR explicit public registration if enabled)
    if (action === "register") {
      if (!password || typeof password !== "string" || password.length < AUTH_CONSTANTS.MIN_PASSWORD_LENGTH) {
        return NextResponse.json(
          { error: `Password must be at least ${AUTH_CONSTANTS.MIN_PASSWORD_LENGTH} characters long.` },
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
      attachSessionCookie(response, token);
      return response;
    }

    // 2. Handle Login / Session Creation (Strict Zero-Trust)
    const user = await findUserByEmail(normalizedEmail);

    if (!password || typeof password !== "string") {
      return NextResponse.json({ error: "Password is required" }, { status: 400 });
    }

    const DUMMY_PASSWORD_HASH = "00000000000000000000000000000000:" + "0".repeat(128);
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

    // 2FA Verification check (supports 6-digit TOTP OR single-use backup recovery code)
    if (user.totpEnabled && user.totpSecret) {
      if (typeof totpCode !== "string" || !totpCode.trim()) {
        return NextResponse.json({
          requires2fa: true,
          email: user.email,
          message: "Two-factor authentication code required",
        });
      }

      const trimmedCode = totpCode.trim();
      const isTotpValid = verifyTotpToken(trimmedCode, decryptSecretAtRest(user.totpSecret));
      if (!isTotpValid) {
        const recovery = verifyAndConsumeRecoveryCode(user.recoveryCodesHash, trimmedCode);
        if (!recovery.matched) {
          return NextResponse.json(
            { error: "Invalid two-factor authentication or recovery code" },
            { status: 401 }
          );
        }
        await updateUserRecoveryCodesHash(user.id, recovery.remainingHashesJson);
        await recordAuditEvent({
          workspaceId: user.workspaceId,
          actor: user.email,
          action: "MFA_RECOVERY_CODE_USED",
          severity: "WARNING",
          details: { email: user.email },
        });
      }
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
    attachSessionCookie(response, token);
    return response;
  } catch {
    return NextResponse.json({ error: "Failed to generate session" }, { status: 500 });
  }
}

export async function GET(req: Request) {
  try {
    const publicRegistrationEnabled =
      process.env.NODE_ENV !== "production" ||
      process.env.ALLOW_PUBLIC_REGISTRATION === "true";

    const token = extractCookieToken(req);
    const result = await verifySignedSessionToken(token);
    if (!result.valid || !result.user || (await isSessionJtiRevoked(result.user.jti))) {
      const userCount = await countUsers();
      const res = NextResponse.json(
        {
          authenticated: false,
          setupRequired: userCount === 0,
          publicRegistrationEnabled,
        },
        { status: 401 }
      );
      if (token) clearSessionCookie(res);
      return res;
    }

    const dbUser = await findActiveUserSessionState({
      uid: result.user.uid,
      email: result.user.email,
    });
    if (
      (result.user.uid && !dbUser) ||
      dbUser?.disabled ||
      (dbUser && typeof result.user.tv === "number" && dbUser.tokenVersion !== result.user.tv)
    ) {
      const userCount = await countUsers();
      const res = NextResponse.json(
        {
          authenticated: false,
          setupRequired: userCount === 0,
          publicRegistrationEnabled,
        },
        { status: 401 }
      );
      clearSessionCookie(res);
      return res;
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

export async function DELETE(req: Request) {
  try {
    const token = extractCookieToken(req);
    const url = new URL(req.url);
    const revokeAllDevices = url.searchParams.get("all") === "true";

    if (token) {
      const result = await verifySignedSessionToken(token);
      if (result.valid && result.user) {
        if (result.user.jti) {
          await revokeSessionJti(result.user.jti, new Date(result.user.exp));
        }
        if (revokeAllDevices && result.user.uid) {
          await incrementUserTokenVersion(result.user.uid);
        }
      }
    }

    const response = NextResponse.json({
      success: true,
      revokedAllDevices: revokeAllDevices,
      message: revokeAllDevices
        ? "Logged out from all active devices"
        : "Logged out successfully",
    });
    clearSessionCookie(response);
    return response;
  } catch {
    return NextResponse.json({ error: "Failed to clear session" }, { status: 500 });
  }
}
