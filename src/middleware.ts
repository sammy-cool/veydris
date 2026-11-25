import { NextResponse } from "next/server";
import type { NextRequest } from "next/server";
import { verifySignedSessionToken } from "@/lib/auth/sessionToken";

const PUBLIC_API_PREFIXES = [
  "/api/health",
  "/api/docs",
  "/api/auth/session",
  "/api/oast/callback",
  "/api/sonar/webhook",
];

function isPublicApiRoute(pathname: string): boolean {
  return PUBLIC_API_PREFIXES.some(
    (prefix) => pathname === prefix || pathname.startsWith(`${prefix}/`)
  );
}

export async function middleware(request: NextRequest) {
  const { pathname } = request.nextUrl;
  const sessionCookie = request.cookies.get("veydris_session");

  let isAuthenticated = false;
  if (sessionCookie?.value) {
    const verification = await verifySignedSessionToken(sessionCookie.value);
    isAuthenticated = verification.valid;
  }

  // Validate Bearer authorization header presence (DB hash verification occurs in Node route handlers)
  const authHeader = request.headers.get("authorization");
  const hasBearerToken = Boolean(
    authHeader && authHeader.startsWith("Bearer ") && authHeader.slice(7).trim().length > 0
  );

  // Zero-Trust API Perimeter Gate: Reject unauthenticated requests to all non-public /api/* endpoints
  if (pathname.startsWith("/api/") && !isPublicApiRoute(pathname)) {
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
  response.headers.set("X-Frame-Options", "DENY");
  response.headers.set("Referrer-Policy", "strict-origin-when-cross-origin");

  return response;
}

export const config = {
  matcher: [
    "/dashboard/:path*",
    "/login",
    "/register",
    "/api/:path*",
  ],
};
