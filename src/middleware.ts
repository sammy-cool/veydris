import { NextResponse } from "next/server";
import type { NextRequest } from "next/server";
import { verifySignedSessionToken } from "@/lib/auth/sessionToken";
import { SITE_CHECK_PATH } from "@/config/site-check.mjs";
import { AUTH_CONSTANTS, PERIMETER_CONSTANTS } from "@/constants";

function isPublicApiRoute(pathname: string): boolean {
  return PERIMETER_CONSTANTS.PUBLIC_API_PREFIXES.some(
    (prefix) => pathname === prefix || pathname.startsWith(`${prefix}/`)
  );
}

function hasValidBearerHeader(request: NextRequest): boolean {
  const authHeader = request.headers.get("authorization");
  return Boolean(
    authHeader && authHeader.startsWith("Bearer ") && authHeader.slice(7).trim().length > 0
  );
}

function buildLoginRedirect(request: NextRequest, pathname: string, hasCookie: boolean): NextResponse {
  const loginUrl = new URL("/login", request.url);
  loginUrl.searchParams.set("from", pathname);
  const response = NextResponse.redirect(loginUrl);
  response.headers.set("Cache-Control", "no-store, private");
  if (hasCookie) {
    response.cookies.delete(AUTH_CONSTANTS.SESSION_COOKIE_NAME);
  }
  return response;
}

export async function middleware(request: NextRequest) {
  const { pathname } = request.nextUrl;
  const sessionCookie = request.cookies.get(AUTH_CONSTANTS.SESSION_COOKIE_NAME);
  const verification = sessionCookie?.value
    ? await verifySignedSessionToken(sessionCookie.value)
    : { valid: false };
  const isAuthenticated = verification.valid;

  // Zero-Trust API Perimeter Gate: Reject unauthenticated requests to all non-public /api/* endpoints
  if (pathname.startsWith("/api/") && !isPublicApiRoute(pathname) && !isAuthenticated && !hasValidBearerHeader(request)) {
    return NextResponse.json(
      { error: "Unauthorized: Valid session or API bearer token required." },
      { status: 401, headers: { "Cache-Control": "private, no-store" } }
    );
  }

  // Protect all /dashboard routes
  if ((pathname.startsWith("/dashboard") || pathname === SITE_CHECK_PATH) && !isAuthenticated) {
    return buildLoginRedirect(request, pathname, Boolean(sessionCookie));
  }

  // Redirect authenticated users away from /login and /register
  if ((pathname === "/login" || pathname === "/register") && isAuthenticated) {
    const response = NextResponse.redirect(new URL("/dashboard", request.url));
    response.headers.set("Cache-Control", "no-store, private");
    return response;
  }

  const response = NextResponse.next();
  const requestId = request.headers.get("x-request-id") || crypto.randomUUID();
  response.headers.set("X-Request-Id", requestId);
  for (const [header, value] of Object.entries(PERIMETER_CONSTANTS.BASELINE_SECURITY_HEADERS)) {
    if (pathname !== SITE_CHECK_PATH || header !== "Referrer-Policy") response.headers.set(header, value);
  }

  return response;
}

export const config = {
  matcher: [
    "/dashboard/:path*",
    "/check-your-site",
    "/login",
    "/register",
    "/api/:path*",
  ],
};
