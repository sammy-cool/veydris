import { NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { generateTotpSecret, generateTotpUri, verifyTotpToken } from "@/lib/auth/totp";
import { recordAuditEvent } from "@/lib/audit/auditLogger";

export async function GET(req: Request) {
  try {
    const { searchParams } = new URL(req.url);
    const email = searchParams.get("email") || "admin@veydris.io";

    const secret = generateTotpSecret();
    const uri = generateTotpUri(email, secret);

    return NextResponse.json({
      success: true,
      email,
      secret,
      otpauthUri: uri,
      instructions: "Scan the QR code or enter the secret in your authenticator app (Google Authenticator, Authy, 1Password).",
    });
  } catch (error: unknown) {
    return NextResponse.json(
      { error: "Failed to generate 2FA credentials", details: (error as Error).message },
      { status: 500 }
    );
  }
}

export async function POST(req: Request) {
  try {
    const body = await req.json();
    const { token, secret, email = "admin@veydris.io" } = body;

    if (!token || !secret) {
      return NextResponse.json(
        { error: "Token and secret are required for 2FA verification" },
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

    await recordAuditEvent({
      actor: email,
      action: "MFA_VERIFIED",
      severity: "INFO",
      details: { email, method: "TOTP_RFC6238", verifiedAt: new Date().toISOString() },
    });

    // Persist TOTP secret and activation to user record
    await prisma.user.updateMany({
      where: { email: email.toLowerCase().trim() },
      data: {
        totpSecret: secret,
        totpEnabled: true,
      },
    });

    return NextResponse.json({
      success: true,
      message: "Two-Factor Authentication (2FA) verified successfully.",
      status: "ACTIVE",
    });
  } catch (error: unknown) {
    return NextResponse.json(
      { error: "Failed to verify 2FA token", details: (error as Error).message },
      { status: 500 }
    );
  }
}
