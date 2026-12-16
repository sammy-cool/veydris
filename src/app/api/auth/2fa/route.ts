import { NextResponse } from "next/server";
import {
  activateUserTotpSecret,
  findUserTwoFactorAuthState,
} from "@/lib/repositories/userRepository";
import {
  generateTotpSecret,
  generateTotpUri,
  verifyAndConsumeTotpToken,
} from "@/lib/auth/totp";
import { verifyPassword } from "@/lib/auth/password";
import { recordAuditEvent } from "@/lib/audit/auditLogger";
import { validateRequestAuth } from "@/lib/auth/apiKeyValidator";
import { parseJsonBody } from "@/lib/api/apiResponse";
import { encryptSecretAtRest, decryptSecretAtRest } from "@/lib/security/secretBox";
import { generateRecoveryBackupCodes } from "@/lib/auth/recovery";

function canManageTarget2fa(
  auth: { userEmail?: string; userRole?: string },
  targetEmail: string
): boolean {
  return (Boolean(auth.userEmail) && targetEmail === auth.userEmail!.toLowerCase()) || auth.userRole === "ADMIN";
}

function countRemainingRecoveryCodes(recoveryCodesHash: string | null | undefined): number {
  if (!recoveryCodesHash) return 0;
  try {
    const parsed: unknown = JSON.parse(recoveryCodesHash);
    return Array.isArray(parsed) ? parsed.length : 0;
  } catch {
    return 0;
  }
}

export async function GET(req: Request) {
  try {
    const auth = await validateRequestAuth(req);
    if (!auth.authenticated) {
      return NextResponse.json(
        { error: "Unauthorized: Authentication required to configure 2FA." },
        { status: 401 }
      );
    }

    const { searchParams } = new URL(req.url);
    const requestedEmail = searchParams.get("email")?.toLowerCase().trim();
    const email = requestedEmail || auth.userEmail;

    if (!email) {
      return NextResponse.json(
        { error: "Email address is required to provision 2FA." },
        { status: 400 }
      );
    }

    if (!canManageTarget2fa(auth, email)) {
      return NextResponse.json(
        { error: "Forbidden: Cannot provision 2FA secrets for another user." },
        { status: 403 }
      );
    }

    if (searchParams.get("status") === "true") {
      const state = await findUserTwoFactorAuthState(email);
      const isSelf = Boolean(auth.userEmail && email === auth.userEmail.toLowerCase());
      if (state && !isSelf && state.workspaceId !== auth.workspaceId) {
        return NextResponse.json(
          { error: "Forbidden: Cannot inspect 2FA status for a user outside your workspace." },
          { status: 403 }
        );
      }
      if (!state && !isSelf) {
        return NextResponse.json({ error: "User account not found in workspace" }, { status: 404 });
      }
      return NextResponse.json({
        success: true,
        totpEnabled: Boolean(state?.totpEnabled),
        remainingRecoveryCodes: countRemainingRecoveryCodes(state?.recoveryCodesHash),
      });
    }

    const secret = generateTotpSecret();
    const uri = generateTotpUri(email, secret);

    return NextResponse.json({
      success: true,
      email,
      secret,
      otpauthUri: uri,
      instructions: "Scan the QR code or enter the secret in your authenticator app (Google Authenticator, Authy, 1Password).",
    });
  } catch {
    return NextResponse.json(
      { error: "Failed to generate 2FA credentials" },
      { status: 500 }
    );
  }
}

async function authorizeExisting2faRotation(
  existingUser: { id: string; totpEnabled: boolean; totpSecret: string | null; passwordHash: string },
  currentPassword: unknown,
  currentToken: unknown
): Promise<NextResponse | null> {
  if (!existingUser.totpEnabled) {
    return null;
  }

  const hasValidPassword =
    typeof currentPassword === "string" &&
    currentPassword.length > 0 &&
    currentPassword.length <= 256 &&
    verifyPassword(currentPassword, existingUser.passwordHash);
  const hasValidExistingTotp =
    typeof existingUser.totpSecret === "string" &&
    typeof currentToken === "string" &&
    currentToken.trim().length > 0 &&
    verifyAndConsumeTotpToken(
      `2fa_rotate:${existingUser.id}`,
      currentToken,
      decryptSecretAtRest(existingUser.totpSecret)
    );

  if (!hasValidPassword && !hasValidExistingTotp) {
    return NextResponse.json(
      { error: "Current password or existing 2FA code is required to rotate an active 2FA secret." },
      { status: 403 }
    );
  }
  return null;
}

export async function POST(req: Request) {
  try {
    const auth = await validateRequestAuth(req);
    if (!auth.authenticated) {
      return NextResponse.json(
        { error: "Unauthorized: Authentication required to activate 2FA." },
        { status: 401 }
      );
    }

    const parsedBody = await parseJsonBody<Record<string, unknown>>(req);
    if (!parsedBody.ok) return parsedBody.response;
    const { token, secret, email, currentPassword, currentToken } = parsedBody.data;
    const targetEmail = (typeof email === "string" && email.trim() ? email : auth.userEmail || "")
      .toLowerCase()
      .trim();

    if (!targetEmail) {
      return NextResponse.json(
        { error: "Email address is required to activate 2FA." },
        { status: 400 }
      );
    }

    if (!canManageTarget2fa(auth, targetEmail)) {
      return NextResponse.json(
        { error: "Forbidden: Cannot modify 2FA settings for another user account." },
        { status: 403 }
      );
    }

    if (typeof token !== "string" || !token.trim() || typeof secret !== "string" || !secret.trim()) {
      return NextResponse.json(
        { error: "Token and secret strings are required for 2FA verification" },
        { status: 400 }
      );
    }

    const existingUser = await findUserTwoFactorAuthState(targetEmail);
    if (!existingUser) {
      return NextResponse.json({ error: "User account not found" }, { status: 404 });
    }
    if (existingUser.workspaceId !== auth.workspaceId) {
      return NextResponse.json(
        { error: "Forbidden: Cannot modify 2FA settings for a user outside your workspace." },
        { status: 403 }
      );
    }
    if (existingUser.disabled) {
      return NextResponse.json(
        { error: "Forbidden: Suspended accounts cannot modify 2FA configuration." },
        { status: 403 }
      );
    }

    const rotationError = await authorizeExisting2faRotation(existingUser, currentPassword, currentToken);
    if (rotationError) return rotationError;

    const isValid = verifyAndConsumeTotpToken(`2fa_activate:${existingUser.id}`, token, secret);
    if (!isValid) {
      return NextResponse.json(
        { error: "Invalid 2FA code. Please ensure your clock is synchronized and retry." },
        { status: 401 }
      );
    }

    const encryptedSecret = encryptSecretAtRest(secret.trim());
    const { plainCodes, hashesJson } = generateRecoveryBackupCodes(8);

    await activateUserTotpSecret(existingUser.id, encryptedSecret, hashesJson);

    await recordAuditEvent({
      workspaceId: existingUser.workspaceId,
      actor: auth.userEmail || targetEmail,
      action: "MFA_VERIFIED",
      severity: "INFO",
      details: { email: targetEmail, method: "TOTP_RFC6238", verifiedAt: new Date().toISOString() },
    });

    return NextResponse.json({
      success: true,
      message: "Two-Factor Authentication (2FA) verified successfully. Save your one-time recovery backup codes securely.",
      status: "ACTIVE",
      recoveryCodes: plainCodes,
    });
  } catch {
    return NextResponse.json(
      { error: "Failed to verify 2FA token" },
      { status: 500 }
    );
  }
}
