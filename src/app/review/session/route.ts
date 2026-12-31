import { NextResponse } from "next/server";
import { validateRequestAuth } from "@/lib/auth/apiKeyValidator";
import { clearSessionCookie } from "@/lib/auth/sessionCookie";

export async function GET(request: Request) {
  const session = await validateRequestAuth(new Request(request.url, {
    headers: { cookie: request.headers.get("cookie") ?? "" },
  }));
  const valid = session.authenticated && session.source === "internal_session" && session.workspaceId;
  const destination = valid ? "/dashboard/review" : "/login?from=/dashboard/review";
  const response = NextResponse.redirect(new URL(destination, request.url));
  response.headers.set("Cache-Control", "private, no-store");
  if (!valid) clearSessionCookie(response, request);
  return response;
}
