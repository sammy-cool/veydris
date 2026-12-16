import { NextResponse } from "next/server";
import { AUTH_CONSTANTS } from "@/constants";
import { parseJsonBody } from "@/lib/api/apiResponse";
import { recordAuditEvent } from "@/lib/audit/auditLogger";
import { createSignedSessionToken } from "@/lib/auth/sessionToken";
import { attachSessionCookie, clearSessionCookie } from "@/lib/auth/sessionCookie";
import {
  consumePasswordResetTokenAndSetPassword,
  findWorkspaceById,
  inspectPasswordResetToken,
} from "@/lib/repositories/userRepository";
import { checkRateLimit, getClientIp } from "@/lib/security/rateLimiter";

export async function GET(req: Request) {
  try {
    const ip = getClientIp(req);
    const rl = checkRateLimit(`recovery_inspect_${ip}`, 20, 60_000);
    if (!rl.allowed) {
      return NextResponse.json(
        { error: "Too many verification attempts. Please retry shortly." },
        { status: 429, headers: { "Retry-After": String(rl.resetSeconds) } }
      );
    }

    const { searchParams } = new URL(req.url);
    const token = searchParams.get("token")?.trim();
    if (!token) {
      return NextResponse.json({ error: "Recovery token is required" }, { status: 400 });
    }

    const record = await inspectPasswordResetToken(token);
    if (!record) {
      return NextResponse.json(
        { error: "Invalid, expired, or already used recovery token" },
        { status: 404 }
      );
    }

    return NextResponse.json({
      valid: true,
      email: record.user.email,
      name: record.user.name,
      role: record.user.role,
      purpose: record.purpose,
      expiresAt: record.expiresAt.toISOString(),
    });
  } catch {
    return NextResponse.json({ error: "Failed to validate recovery token" }, { status: 500 });
  }
}

export async function POST(req: Request) {
  try {
    const ip = getClientIp(req);
    const rl = checkRateLimit(`recovery_redeem_${ip}`, 10, 60_000);
    if (!rl.allowed) {
      return NextResponse.json(
        { error: "Too many password reset attempts. Please retry shortly." },
        { status: 429, headers: { "Retry-After": String(rl.resetSeconds) } }
      );
    }

    const parsedBody = await parseJsonBody<Record<string, unknown>>(req);
    if (!parsedBody.ok) return parsedBody.response;
    const { token, password } = parsedBody.data;

    if (typeof token !== "string" || !token.trim()) {
      return NextResponse.json({ error: "Recovery token is required" }, { status: 400 });
    }

    if (
      typeof password !== "string" ||
      password.length < AUTH_CONSTANTS.MIN_PASSWORD_LENGTH ||
      password.length > 256
    ) {
      return NextResponse.json(
        {
          error: `Password must be between ${AUTH_CONSTANTS.MIN_PASSWORD_LENGTH} and 256 characters long.`,
        },
        { status: 400 }
      );
    }

    const redeemed = await consumePasswordResetTokenAndSetPassword(token.trim(), password);
    if (!redeemed) {
      return NextResponse.json(
        { error: "Invalid, expired, or already used recovery token" },
        { status: 400 }
      );
    }

    const { updatedUser, purpose } = redeemed;

    await recordAuditEvent({
      workspaceId: updatedUser.workspaceId,
      actor: updatedUser.email,
      action: purpose === "INVITE" ? "RBAC_USER_ACTIVATED" : "PASSWORD_RECOVERY_COMPLETED",
      severity: "WARNING",
      details: { email: updatedUser.email, purpose },
    });

    // A password recovery link cannot replace an enrolled second factor.
    // Only a first-time invitation without MFA can establish a session here.
    if (purpose !== "INVITE" || updatedUser.totpEnabled) {
      const response = NextResponse.json({
        success: true,
        requiresLogin: true,
        email: updatedUser.email,
        message: "Password updated. Sign in with your new password to continue.",
      });
      clearSessionCookie(response, req);
      return response;
    }

    const sessionToken = await createSignedSessionToken({
      uid: updatedUser.id,
      wid: updatedUser.workspaceId,
      tv: updatedUser.tokenVersion,
      email: updatedUser.email,
      name: updatedUser.name,
      role: updatedUser.role,
    });

    const workspace = await findWorkspaceById(updatedUser.workspaceId);

    const response = NextResponse.json({
      success: true,
      user: {
        email: updatedUser.email,
        name: updatedUser.name,
        role: updatedUser.role,
        workspaceId: updatedUser.workspaceId,
        workspaceName: workspace?.name || "Security Workspace",
        plan: workspace?.plan || "FREE",
      },
    });

    attachSessionCookie(response, sessionToken, req);

    return response;
  } catch {
    return NextResponse.json({ error: "Failed to complete password recovery" }, { status: 500 });
  }
}
