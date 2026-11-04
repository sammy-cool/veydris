import crypto from "node:crypto";
import { prisma } from "@/lib/db/prisma";

export interface AuthValidationResult {
  authenticated: boolean;
  keyId?: string;
  keyName?: string;
  source: "api_key" | "internal_session" | "unauthenticated";
}

/**
 * Validates request authorization header against registered API keys in SQLite.
 * Also allows internal UI requests without Bearer tokens while providing API gate for external headless requests.
 */
export async function validateRequestAuth(req: Request): Promise<AuthValidationResult> {
  const authHeader = req.headers.get("authorization");

  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    // Check if request is from authenticated browser session or genuine same-origin Next.js dashboard UI
    const cookieHeader = req.headers.get("cookie");
    if (cookieHeader && cookieHeader.includes("veydris_session=")) {
      return { authenticated: true, source: "internal_session" };
    }

    const referer = req.headers.get("referer");
    const host = req.headers.get("host");
    if (referer && host) {
      try {
        const refererUrl = new URL(referer);
        if (refererUrl.host === host) {
          return { authenticated: true, source: "internal_session" };
        }
      } catch {
        // Invalid referer URL format
      }
    }
    return { authenticated: false, source: "unauthenticated" };
  }

  const token = authHeader.replace("Bearer ", "").trim();
  if (!token) {
    return { authenticated: false, source: "unauthenticated" };
  }

  const keyHash = crypto.createHash("sha256").update(token).digest("hex");

  try {
    const matchedKey = await prisma.apiKey.findFirst({
      where: { keyHash },
    });

    if (matchedKey) {
      // Asynchronously bump last used timestamp
      prisma.apiKey.update({
        where: { id: matchedKey.id },
        data: { lastUsedAt: new Date() },
      }).catch(() => null);

      return {
        authenticated: true,
        keyId: matchedKey.id,
        keyName: matchedKey.name,
        source: "api_key",
      };
    }
  } catch {
    // Database query failed
  }

  return { authenticated: false, source: "unauthenticated" };
}
