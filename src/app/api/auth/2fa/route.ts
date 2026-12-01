import { NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { generateTotpSecret, generateTotpUri, verifyTotpToken } from "@/lib/auth/totp";
import { recordAuditEvent } from "@/lib/audit/auditLogger";
import { validateRequestAuth } from "@/lib/auth/apiKeyValidator";
import { parseJsonBody } from "@/lib/api/apiResponse";
import { encryptSecretAtRest } from "@/lib/security/secretBox";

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

    if ((!auth.userEmail || email !== auth.userEmail.toLowerCase()) && auth.userRole !== "ADMIN") {
      return NextResponse.json(
        { error: "Forbidden: Cannot provision 2FA secrets for another user." },
        { status: 403 }
      );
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
    const { token, secret, email } = parsedBody.data;
    const targetEmail = (typeof email === "string" && email.trim() ? email : auth.userEmail || "")
      .toLowerCase()
      .trim();

    if (!targetEmail) {
      return NextResponse.json(
        { error: "Email address is required to activate 2FA." },
        { status: 400 }
      );
    }

    if ((!auth.userEmail || targetEmail !== auth.userEmail.toLowerCase()) && auth.userRole !== "ADMIN") {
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

    const isValid = verifyTotpToken(token, secret);

    if (!isValid) {
      return NextResponse.json(
        { error: "Invalid 2FA code. Please ensure your clock is synchronized and retry." },
        { status: 401 }
      );
    }

    const encryptedSecret = encryptSecretAtRest(secret.trim());

    // Persist TOTP secret and activation to user record
    const updated = await prisma.user.updateMany({
      where: { email: targetEmail },
      data: {
        totpSecret: encryptedSecret,
        totpEnabled: true,
      },
    });

    if (updated.count === 0) {
      return NextResponse.json(
        { error: "User account not found" },
        { status: 404 }
      );
    }

    await recordAuditEvent({
      actor: auth.userEmail || targetEmail,
      action: "MFA_VERIFIED",
      severity: "INFO",
      details: { email: targetEmail, method: "TOTP_RFC6238", verifiedAt: new Date().toISOString() },
    });

    return NextResponse.json({
      success: true,
      message: "Two-Factor Authentication (2FA) verified successfully.",
      status: "ACTIVE",
    });
  } catch {
    return NextResponse.json(
      { error: "Failed to verify 2FA token" },
      { status: 500 }
    );
  }
}
