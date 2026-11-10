import { NextResponse } from "next/server";
import { createSignedSessionToken, verifySignedSessionToken } from "@/lib/auth/sessionToken";

export async function POST(req: Request) {
  try {
    const body = await req.json();
    const { email, name, role } = body;

    if (!email || typeof email !== "string" || !email.includes("@")) {
      return NextResponse.json({ error: "A valid email address is required" }, { status: 400 });
    }

    const token = await createSignedSessionToken({ email, name, role });
    const response = NextResponse.json({
      success: true,
      token,
      user: {
        email: email.toLowerCase().trim(),
        name: name || email.split("@")[0].toUpperCase(),
        role: role || "ADMIN",
      },
    });

    // Set signed cookie with 7 days expiration
    response.cookies.set("veydris_session", token, {
      path: "/",
      maxAge: 7 * 24 * 60 * 60,
      httpOnly: false, // accessible to client for user profile display if needed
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
    const match = cookieHeader.match(/veydris_session=([^;]+)/);
    const token = match ? decodeURIComponent(match[1]) : null;

    const result = await verifySignedSessionToken(token);
    if (!result.valid || !result.user) {
      return NextResponse.json({ authenticated: false }, { status: 401 });
    }

    return NextResponse.json({ authenticated: true, user: result.user });
  } catch (error: any) {
    return NextResponse.json({ error: error.message }, { status: 500 });
  }
}
