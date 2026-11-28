import { NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { AUTH_CONSTANTS } from "@/constants";
import { createSignedSessionToken, verifySignedSessionToken } from "@/lib/auth/sessionToken";
import { verifyPassword, hashPassword } from "@/lib/auth/password";
import { verifyTotpToken } from "@/lib/auth/totp";
import { parseJsonBody } from "@/lib/api/apiResponse";

export async function POST(req: Request) {
  try {
    const parsedBody = await parseJsonBody<Record<string, unknown>>(req);
    if (!parsedBody.ok) return parsedBody.response;
    const { email, password, name, action, totpCode } = parsedBody.data;

    if (!email || typeof email !== "string" || !email.includes("@")) {
      return NextResponse.json({ error: "A valid email address is required" }, { status: 400 });
    }

    const normalizedEmail = email.toLowerCase().trim();

    // 1. Handle Registration
    if (action === "register") {
      if (!password || typeof password !== "string" || password.length < AUTH_CONSTANTS.MIN_PASSWORD_LENGTH) {
        return NextResponse.json(
          { error: `Password must be at least ${AUTH_CONSTANTS.MIN_PASSWORD_LENGTH} characters long.` },
          { status: 400 }
        );
      }

      const userCount = await prisma.user.count();
      const isFirstUser = userCount === 0;

      // In production, lock open public registration by default unless explicitly opted-in
      if (!isFirstUser && process.env.NODE_ENV === "production" && process.env.ALLOW_PUBLIC_REGISTRATION !== "true") {
        return NextResponse.json(
          { error: "Public registration is disabled. Please contact your organization administrator." },
          { status: 403 }
        );
      }

      const existingUser = await prisma.user.findUnique({
        where: { email: normalizedEmail },
      });

      if (existingUser) {
        return NextResponse.json(
          { error: "A user with this email address already exists." },
          { status: 409 }
        );
      }

      const passwordHash = hashPassword(password);
      // First registered user bootstraps as Super-Admin; all subsequent self-registrations strictly receive least-privilege AUDITOR role
      const effectiveRole = isFirstUser ? AUTH_CONSTANTS.DEFAULT_ROLE : AUTH_CONSTANTS.PUBLIC_REGISTRATION_ROLE;

      const newUser = await prisma.user.create({
        data: {
          email: normalizedEmail,
          name: (typeof name === "string" && name.trim()) || normalizedEmail.split("@")[0].toUpperCase(),
          passwordHash,
          role: effectiveRole,
        },
      });

      const token = await createSignedSessionToken({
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
        },
      });

      response.cookies.set(AUTH_CONSTANTS.SESSION_COOKIE_NAME, token, {
        path: "/",
        maxAge: AUTH_CONSTANTS.SESSION_MAX_AGE_SECONDS,
        httpOnly: true,
        sameSite: "lax",
        secure: process.env.NODE_ENV === "production",
      });

      return response;
    }

    // 2. Handle Login / Session Creation (Strict Zero-Trust: Zero hardcoded backdoors)
    const user = await prisma.user.findUnique({
      where: { email: normalizedEmail },
    });

    if (!user) {
      return NextResponse.json(
        { error: "Invalid credentials: user not found" },
        { status: 401 }
      );
    }

    // Enforce password verification
    if (!password || typeof password !== "string") {
      return NextResponse.json(
        { error: "Password is required" },
        { status: 400 }
      );
    }

    if (!verifyPassword(password, user.passwordHash)) {
      return NextResponse.json(
        { error: "Invalid credentials: password incorrect" },
        { status: 401 }
      );
    }

    // 2FA Verification check if user has 2FA enabled
    if (user.totpEnabled && user.totpSecret) {
      if (typeof totpCode !== "string" || !totpCode.trim()) {
        return NextResponse.json({
          requires2fa: true,
          email: user.email,
          message: "Two-factor authentication code required",
        });
      }

      const isTotpValid = verifyTotpToken(totpCode, user.totpSecret);
      if (!isTotpValid) {
        return NextResponse.json(
          { error: "Invalid two-factor authentication code" },
          { status: 401 }
        );
      }
    }

    const token = await createSignedSessionToken({
      email: user.email,
      name: user.name,
      role: user.role,
    });

    const response = NextResponse.json({
      success: true,
      token,
      user: {
        email: user.email,
        name: user.name,
        role: user.role,
      },
    });

    response.cookies.set(AUTH_CONSTANTS.SESSION_COOKIE_NAME, token, {
      path: "/",
      maxAge: AUTH_CONSTANTS.SESSION_MAX_AGE_SECONDS,
      httpOnly: true,
      sameSite: "lax",
      secure: process.env.NODE_ENV === "production",
    });

    return response;
  } catch (error: any) {
    return NextResponse.json(
      { error: "Failed to generate session", details: error.message },
      { status: 500 }
    );
  }
}

export async function GET(req: Request) {
  try {
    const cookieHeader = req.headers.get("cookie") || "";
    const match = cookieHeader.match(new RegExp(`${AUTH_CONSTANTS.SESSION_COOKIE_NAME}=([^;]+)`));
    const token = match ? decodeURIComponent(match[1]) : null;

    const result = await verifySignedSessionToken(token);
    if (!result.valid || !result.user) {
      const userCount = await prisma.user.count();
      return NextResponse.json({ authenticated: false, setupRequired: userCount === 0 }, { status: 401 });
    }

    return NextResponse.json({ authenticated: true, user: result.user });
  } catch (error: any) {
    return NextResponse.json({ error: error.message }, { status: 500 });
  }
}

export async function DELETE() {
  try {
    const response = NextResponse.json({ success: true, message: "Logged out successfully" });
    response.cookies.set(AUTH_CONSTANTS.SESSION_COOKIE_NAME, "", {
      path: "/",
      maxAge: 0,
      expires: new Date(0),
      httpOnly: true,
      sameSite: "lax",
      secure: process.env.NODE_ENV === "production",
    });
    return response;
  } catch (error: any) {
    return NextResponse.json({ error: error.message }, { status: 500 });
  }
}
