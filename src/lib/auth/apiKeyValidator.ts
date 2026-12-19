import crypto from "node:crypto";
import { prisma } from "@/lib/db/prisma";
import { AUTH_CONSTANTS } from "@/constants";
import { logger } from "@/lib/logger";
import { verifySignedSessionToken } from "./sessionToken";
import { resolveApiKeyScope, resolveSessionScope, type PrincipalRole } from "./principalPolicy";
import {
  findActiveUserSessionState,
  isSessionJtiRevoked,
} from "@/lib/repositories/userRepository";

export type AuthRole = PrincipalRole;

export interface AuthValidationResult {
  authenticated: boolean;
  workspaceId: string;
  keyId?: string;
  keyName?: string;
  userId?: string;
  userRole?: AuthRole;
  userEmail?: string;
  source: "api_key" | "internal_session" | "unauthenticated";
}

function extractSessionCookieToken(req: Request): string | null {
  const cookieHeader = req.headers.get("cookie");
  const cookiePrefix = `${AUTH_CONSTANTS.SESSION_COOKIE_NAME}=`;
  if (!cookieHeader || !cookieHeader.includes(cookiePrefix)) {
    return null;
  }
  const rawCookie = cookieHeader
    .split(";")
    .map((c) => c.trim())
    .find((c) => c.startsWith(cookiePrefix));
  if (!rawCookie) return null;
  try {
    return decodeURIComponent(rawCookie.slice(cookiePrefix.length));
  } catch {
    return null;
  }
}

async function validateSessionCookieAuth(req: Request): Promise<AuthValidationResult> {
  const token = extractSessionCookieToken(req);
  const verified = await verifySignedSessionToken(token);
  if (!verified.valid || !verified.user) {
    return { authenticated: false, workspaceId: AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID, source: "unauthenticated" };
  }

  const sessionUser = verified.user;
  if (await isSessionJtiRevoked(sessionUser.jti)) {
    return { authenticated: false, workspaceId: AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID, source: "unauthenticated" };
  }

  const allowTestFixture = process.env.NODE_ENV === "test";
  let dbUser: Awaited<ReturnType<typeof findActiveUserSessionState>> = null;
  try {
    dbUser = await findActiveUserSessionState({
      uid: sessionUser.uid,
      email: sessionUser.email,
    });
  } catch (err) {
    logger.warn("Session DB user lookup failed", { error: err });
  }
  const scope = resolveSessionScope(sessionUser, dbUser, allowTestFixture, AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID);
  if (!scope) {
    return { authenticated: false, workspaceId: AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID, source: "unauthenticated" };
  }
  return {
    authenticated: true,
    workspaceId: scope.workspaceId,
    userId: dbUser?.id,
    userRole: scope.role,
    userEmail: dbUser?.email ?? sessionUser.email,
    source: "internal_session",
  };
}

/**
 * Validates Bearer API keys (scoped role + expiry + workspace enforced) or HMAC-SHA256 session cookies
 * (with DB session revocation + tokenVersion + live RBAC role enforcement).
 */
export async function validateRequestAuth(
  req: Request,
  options: { recordUsage?: boolean } = {}
): Promise<AuthValidationResult> {
  const authHeader = req.headers.get("authorization");

  if (authHeader === null) {
    return validateSessionCookieAuth(req);
  }

  const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
  if (!token) {
    return { authenticated: false, workspaceId: AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID, source: "unauthenticated" };
  }

  const keyHash = crypto.createHash("sha256").update(token).digest("hex");

  try {
    const matches = await prisma.apiKey.findMany({ where: { keyHash }, take: 2 });
    const matchedKey = matches.length === 1 ? matches[0] : undefined;

    if (matchedKey) {
      const scope = resolveApiKeyScope(matchedKey);
      if (!scope) {
        return { authenticated: false, workspaceId: AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID, source: "unauthenticated" };
      }
      if (matchedKey.expiresAt && matchedKey.expiresAt.getTime() <= Date.now()) {
        return { authenticated: false, workspaceId: AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID, source: "unauthenticated" };
      }

      // Asynchronously bump last used timestamp (updateMany avoids P2025 stderr noise if deleted concurrently)
      if (options.recordUsage !== false) {
        prisma.apiKey
          .updateMany({
            where: { id: matchedKey.id },
            data: { lastUsedAt: new Date() },
          })
          .catch(() => null);
      }

      return {
        authenticated: true,
        workspaceId: scope.workspaceId,
        keyId: matchedKey.id,
        keyName: matchedKey.name,
        userRole: scope.role,
        source: "api_key",
      };
    }
  } catch (err) {
    logger.error("API key lookup failed", { error: err });
  }

  return { authenticated: false, workspaceId: AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID, source: "unauthenticated" };
}
