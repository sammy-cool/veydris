import { NextResponse } from "next/server";
import type { NextRequest } from "next/server";
import { verifySignedSessionToken } from "@/lib/auth/sessionToken";

export async function middleware(request: NextRequest) {
  const { pathname } = request.nextUrl;
  const sessionCookie = request.cookies.get("veydris_session");

  let isAuthenticated = false;
  if (sessionCookie?.value) {
    const verification = await verifySignedSessionToken(sessionCookie.value);
    isAuthenticated = verification.valid;
  }

  // Check authorization header for API requests
  const authHeader = request.headers.get("authorization");
  const hasBearerToken = authHeader && authHeader.startsWith("Bearer ");

  // Protect sensitive API routes
  const isProtectedApi =
    pathname.startsWith("/api/backup") ||
    pathname.startsWith("/api/keys") ||
    pathname.startsWith("/api/settings") ||
    pathname.startsWith("/api/audit-logs");

  if (isProtectedApi) {
    if (!isAuthenticated && !hasBearerToken) {
      return NextResponse.json(
        { error: "Unauthorized: Valid session or API bearer token required." },
        { status: 401 }
      );
    }
  }

  // Protect all /dashboard routes
  if (pathname.startsWith("/dashboard")) {
    if (!isAuthenticated) {
      const loginUrl = new URL("/login", request.url);
      loginUrl.searchParams.set("from", pathname);
      const response = NextResponse.redirect(loginUrl);
      if (sessionCookie) {
        response.cookies.delete("veydris_session");
      }
      return response;
    }
  }

  // Redirect authenticated users away from /login and /register
  if ((pathname === "/login" || pathname === "/register") && isAuthenticated) {
    return NextResponse.redirect(new URL("/dashboard", request.url));
  }

  const response = NextResponse.next();

  // Baseline HTTP Hardening Headers
  response.headers.set("X-Content-Type-Options", "nosniff");
  response.headers.set("X-Frame-Options", "SAMEORIGIN");
  response.headers.set("Referrer-Policy", "strict-origin-when-cross-origin");

  return response;
}

export const config = {
  matcher: [
    "/dashboard/:path*",
    "/login",
    "/register",
    "/api/backup",
    "/api/backup/:path*",
    "/api/keys",
    "/api/keys/:path*",
    "/api/settings/:path*",
    "/api/audit-logs",
    "/api/audit-logs/:path*",
  ],
};
