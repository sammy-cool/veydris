import type { NextResponse } from "next/server";
import { AUTH_CONSTANTS } from "@/constants";

function isHttpsCookieContext(req?: Request): boolean {
  if (req) {
    const forwardedProto = req.headers.get("x-forwarded-proto")?.split(",")[0]?.trim().toLowerCase();
    if (forwardedProto === "https") return true;
    if (forwardedProto === "http") return false;
    try {
      const parsed = new URL(req.url);
      if (parsed.protocol === "https:") return true;
      if (parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1") return false;
    } catch {
      // Fallback to environment default below
    }
  }
  return process.env.NODE_ENV === "production";
}

export function attachSessionCookie(response: NextResponse, token: string, req?: Request): void {
  response.cookies.set(AUTH_CONSTANTS.SESSION_COOKIE_NAME, token, {
    path: "/",
    maxAge: AUTH_CONSTANTS.SESSION_MAX_AGE_SECONDS,
    httpOnly: true,
    sameSite: "lax",
    secure: isHttpsCookieContext(req),
  });
}

export function clearSessionCookie(response: NextResponse, req?: Request): void {
  response.cookies.set(AUTH_CONSTANTS.SESSION_COOKIE_NAME, "", {
    path: "/",
    maxAge: 0,
    expires: new Date(0),
    httpOnly: true,
    sameSite: "lax",
    secure: isHttpsCookieContext(req),
  });
}
