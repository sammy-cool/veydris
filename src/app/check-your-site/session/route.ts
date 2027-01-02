import { NextResponse } from "next/server";
import { SITE_CHECK_PATH } from "@/config/site-check.mjs";
import { validateRequestAuth } from "@/lib/auth/apiKeyValidator";
import { clearSessionCookie } from "@/lib/auth/sessionCookie";

export async function GET(request: Request) {
  const session = await validateRequestAuth(new Request(request.url, {
    headers: { cookie: request.headers.get("cookie") ?? "" },
  }));
  const valid = session.authenticated && session.source === "internal_session" && session.workspaceId;
  const destination = new URL(valid ? SITE_CHECK_PATH : "/login", request.url);
  if (!valid) destination.searchParams.set("from", SITE_CHECK_PATH);
  const response = NextResponse.redirect(destination);
  response.headers.set("Cache-Control", "private, no-store");
  if (!valid) clearSessionCookie(response, request);
  return response;
}
