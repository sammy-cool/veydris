import crypto from "node:crypto";
import { prisma } from "@/lib/db/prisma";
import { AUTH_CONSTANTS } from "@/constants";
import { verifySignedSessionToken } from "./sessionToken";

export interface AuthValidationResult {
  authenticated: boolean;
  keyId?: string;
  keyName?: string;
  userRole?: "ADMIN" | "OPERATOR" | "AUDITOR";
  userEmail?: string;
  source: "api_key" | "internal_session" | "unauthenticated";
}

/**
 * Validates request authorization header against registered API keys in SQLite.
 * Also validates internal UI requests with signed session tokens while providing API gate for external headless requests.
 */
export async function validateRequestAuth(req: Request): Promise<AuthValidationResult> {
  const authHeader = req.headers.get("authorization");

  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    // 1. Authenticated browser session cookie with cryptographic signature verification
    const cookieHeader = req.headers.get("cookie");
    const cookiePrefix = `${AUTH_CONSTANTS.SESSION_COOKIE_NAME}=`;
    if (cookieHeader && cookieHeader.includes(cookiePrefix)) {
      const rawCookie = cookieHeader
        .split(";")
        .map((c) => c.trim())
        .find((c) => c.startsWith(cookiePrefix));
      let token: string | null = null;
      if (rawCookie) {
        try {
          token = decodeURIComponent(rawCookie.slice(cookiePrefix.length));
        } catch {
          token = null;
        }
      }
      const verified = await verifySignedSessionToken(token);
      if (verified.valid && verified.user) {
        return {
          authenticated: true,
          userRole: verified.user.role,
          userEmail: verified.user.email,
          source: "internal_session",
        };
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
        userRole: "ADMIN",
        source: "api_key",
      };
    }
  } catch {
    // Database query failed
  }

  return { authenticated: false, source: "unauthenticated" };
}
