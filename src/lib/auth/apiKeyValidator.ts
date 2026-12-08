import crypto from "node:crypto";
import { prisma } from "@/lib/db/prisma";
import { AUTH_CONSTANTS } from "@/constants";
import { logger } from "@/lib/logger";
import { verifySignedSessionToken } from "./sessionToken";
import {
  findActiveUserSessionState,
  isSessionJtiRevoked,
} from "@/lib/repositories/userRepository";

export type AuthRole = "ADMIN" | "OPERATOR" | "AUDITOR";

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

function normalizeAuthRole(raw?: string | null, fallback: AuthRole = "AUDITOR"): AuthRole {
  const upper = raw?.toUpperCase();
  if (upper === "ADMIN" || upper === "OPERATOR" || upper === "AUDITOR") {
    return upper;
  }
  return fallback;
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

  let effectiveRole: AuthRole = sessionUser.role;
  let effectiveEmail = sessionUser.email;
  let resolvedUserId: string | undefined = sessionUser.uid;
  let resolvedWorkspaceId: string = sessionUser.wid || AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID;

  try {
    const dbUser = await findActiveUserSessionState({
      uid: sessionUser.uid,
      email: sessionUser.email,
    });

    if (sessionUser.uid && !dbUser) {
      return { authenticated: false, workspaceId: AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID, source: "unauthenticated" };
    }

    if (dbUser) {
      if (dbUser.disabled) {
        return { authenticated: false, workspaceId: AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID, source: "unauthenticated" };
      }
      if (typeof sessionUser.tv === "number" && dbUser.tokenVersion !== sessionUser.tv) {
        return { authenticated: false, workspaceId: AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID, source: "unauthenticated" };
      }
      resolvedUserId = dbUser.id;
      resolvedWorkspaceId = dbUser.workspaceId || AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID;
      effectiveEmail = dbUser.email;
      effectiveRole = normalizeAuthRole(dbUser.role);
    }
  } catch (err) {
    logger.warn("Session DB user lookup failed", { error: err });
    // Only allow stateless tokens without uid in isolated unit tests
    if (sessionUser.uid || process.env.NODE_ENV !== "test") {
      return { authenticated: false, workspaceId: AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID, source: "unauthenticated" };
    }
  }

  return {
    authenticated: true,
    workspaceId: resolvedWorkspaceId,
    userId: resolvedUserId,
    userRole: effectiveRole,
    userEmail: effectiveEmail,
    source: "internal_session",
  };
}

/**
 * Validates Bearer API keys (scoped role + expiry + workspace enforced) or HMAC-SHA256 session cookies
 * (with DB session revocation + tokenVersion + live RBAC role enforcement).
 */
export async function validateRequestAuth(req: Request): Promise<AuthValidationResult> {
  const authHeader = req.headers.get("authorization");

  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    return validateSessionCookieAuth(req);
  }

  const token = authHeader.replace("Bearer ", "").trim();
  if (!token) {
    return { authenticated: false, workspaceId: AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID, source: "unauthenticated" };
  }

  const keyHash = crypto.createHash("sha256").update(token).digest("hex");

  try {
    const matchedKey = await prisma.apiKey.findFirst({
      where: { keyHash },
    });

    if (matchedKey) {
      if (matchedKey.expiresAt && matchedKey.expiresAt.getTime() <= Date.now()) {
        return { authenticated: false, workspaceId: AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID, source: "unauthenticated" };
      }

      // Asynchronously bump last used timestamp (updateMany avoids P2025 stderr noise if deleted concurrently)
      prisma.apiKey
        .updateMany({
          where: { id: matchedKey.id },
          data: { lastUsedAt: new Date() },
        })
        .catch(() => null);

      return {
        authenticated: true,
        workspaceId: matchedKey.workspaceId || AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID,
        keyId: matchedKey.id,
        keyName: matchedKey.name,
        userRole: normalizeAuthRole(matchedKey.role, "OPERATOR"),
        source: "api_key",
      };
    }
  } catch (err) {
    logger.error("API key lookup failed", { error: err });
  }

  return { authenticated: false, workspaceId: AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID, source: "unauthenticated" };
}
