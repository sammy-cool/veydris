import { NextResponse } from "next/server";
import type { NextRequest } from "next/server";
import { verifySignedSessionToken } from "@/lib/auth/sessionToken";
import { AUTH_CONSTANTS, PERIMETER_CONSTANTS } from "@/constants";

function isPublicApiRoute(pathname: string): boolean {
  return PERIMETER_CONSTANTS.PUBLIC_API_PREFIXES.some(
    (prefix) => pathname === prefix || pathname.startsWith(`${prefix}/`)
  );
}

export async function middleware(request: NextRequest) {
  const { pathname } = request.nextUrl;
  const sessionCookie = request.cookies.get(AUTH_CONSTANTS.SESSION_COOKIE_NAME);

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
      response.headers.set("Cache-Control", "no-store, private");
      if (sessionCookie) {
        response.cookies.delete(AUTH_CONSTANTS.SESSION_COOKIE_NAME);
      }
      return response;
    }
  }

  // Redirect authenticated users away from /login and /register
  if ((pathname === "/login" || pathname === "/register") && isAuthenticated) {
    const response = NextResponse.redirect(new URL("/dashboard", request.url));
    response.headers.set("Cache-Control", "no-store, private");
    return response;
  }

  const response = NextResponse.next();

  // Request Correlation ID & Baseline HTTP Hardening Headers
  const requestId = request.headers.get("x-request-id") || crypto.randomUUID();
  response.headers.set("X-Request-Id", requestId);
  for (const [header, value] of Object.entries(PERIMETER_CONSTANTS.BASELINE_SECURITY_HEADERS)) {
    response.headers.set(header, value);
  }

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
