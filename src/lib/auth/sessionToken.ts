import { BRAND } from "@/config/brand";
import { AUTH_CONSTANTS } from "@/constants";

const globalForSession = globalThis as unknown as {
  __veydrisEphemeralSessionSecret?: string;
};

function getSessionSecret(): string {
  const configured = process.env.SESSION_SECRET?.trim();
  if (configured && configured.length > 0) {
    return configured;
  }
  if (process.env.NODE_ENV === "production") {
    throw new Error("SESSION_SECRET is required in production");
  }
  if (!globalForSession.__veydrisEphemeralSessionSecret) {
    const bytes = new Uint8Array(32);
    crypto.getRandomValues(bytes);
    globalForSession.__veydrisEphemeralSessionSecret = Array.from(bytes, (b) =>
      b.toString(16).padStart(2, "0")
    ).join("");
  }
  return globalForSession.__veydrisEphemeralSessionSecret;
}

const enc = new TextEncoder();

export interface SessionUser {
  uid?: string;
  wid?: string;
  jti?: string;
  tv?: number;
  email: string;
  name: string;
  role: "ADMIN" | "OPERATOR" | "AUDITOR";
  exp: number;
}

export interface SessionVerificationResult {
  valid: boolean;
  user?: SessionUser;
  expired?: boolean;
  error?: string;
}

/**
 * Creates a cryptographically signed HMAC-SHA256 session token.
 */
export async function createSignedSessionToken(
  user: { email: string; name?: string; role?: string; uid?: string; wid?: string; tv?: number; jti?: string },
  maxAgeMs = AUTH_CONSTANTS.SESSION_MAX_AGE_MS
): Promise<string> {
  const upperRole = user.role?.toUpperCase();
  const safeRole: SessionUser["role"] =
    upperRole === "ADMIN" || upperRole === "OPERATOR" || upperRole === "AUDITOR"
      ? upperRole
      : "AUDITOR";

  const payload: SessionUser = {
    ...(user.uid ? { uid: user.uid } : {}),
    ...(user.wid ? { wid: user.wid } : {}),
    jti: user.jti || crypto.randomUUID(),
    ...(typeof user.tv === "number" ? { tv: user.tv } : {}),
    email: user.email.toLowerCase().trim(),
    name: user.name?.trim() || user.email.split("@")[0].toUpperCase() || "SecOps User",
    role: safeRole,
    exp: Date.now() + maxAgeMs,
  };

  const b64 = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(getSessionSecret()),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(b64));
  const hexSig = Buffer.from(sig).toString("hex");

  return `${b64}.${hexSig}`;
}

function parseValidatedPayload(b64: string): SessionVerificationResult {
  const data = JSON.parse(Buffer.from(b64, "base64url").toString("utf-8")) as Partial<SessionUser>;
  if (
    !data ||
    typeof data.email !== "string" ||
    !data.email.includes("@") ||
    typeof data.role !== "string" ||
    !["ADMIN", "OPERATOR", "AUDITOR"].includes(data.role)
  ) {
    return { valid: false, error: "Malformed session claims" };
  }
  if (process.env.NODE_ENV === "production" && (
    typeof data.uid !== "string" || !data.uid ||
    typeof data.wid !== "string" || !data.wid ||
    typeof data.jti !== "string" || !data.jti ||
    typeof data.tv !== "number" || !Number.isSafeInteger(data.tv) || data.tv < 0
  )) {
    return { valid: false, error: "Missing persistent session claims" };
  }
  if (typeof data.exp !== "number" || !Number.isFinite(data.exp) || Date.now() >= data.exp) {
    return { valid: false, expired: true, error: "Session token expired" };
  }
  return { valid: true, user: data as SessionUser };
}

function parseLegacyTestToken(token: string): SessionVerificationResult | null {
  if (process.env.NODE_ENV !== "test") return null;
  try {
    if (token.startsWith("{") || token.startsWith("%7B")) {
      const data = JSON.parse(decodeURIComponent(token));
      const rawRole = typeof data.role === "string" ? data.role.toUpperCase().trim() : "";
      let parsedRole: SessionUser["role"] = "ADMIN";
      if (rawRole === "AUDITOR") parsedRole = "AUDITOR";
      else if (rawRole === "OPERATOR") parsedRole = "OPERATOR";
      return {
        valid: true,
        user: {
          email: data.email || "dev@veydris.local",
          name: data.name || "SecOps Admin",
          role: parsedRole,
          exp: Date.now() + 86400000,
        },
      };
    }
    if (token === "demo" || token === "test") {
      return {
        valid: true,
        user: {
          email: BRAND.defaultAdminEmail,
          name: "SecOps Admin",
          role: "ADMIN",
          exp: Date.now() + 86400000,
        },
      };
    }
  } catch {
    return null;
  }
  return null;
}

/**
 * Verifies a signed HMAC-SHA256 session token.
 * Also provides backwards compatibility for development mocks.
 */
export async function verifySignedSessionToken(
  tokenString?: string | null
): Promise<SessionVerificationResult> {
  if (!tokenString || typeof tokenString !== "string") {
    return { valid: false, error: "Missing token" };
  }

  const token = tokenString.trim();
  const dotIdx = token.indexOf(".");
  if (dotIdx > 0 && token.indexOf(".", dotIdx + 1) === -1 && token.length - dotIdx - 1 === 64) {
    try {
      const b64 = token.slice(0, dotIdx);
      const hexSig = token.slice(dotIdx + 1);
      const key = await crypto.subtle.importKey(
        "raw",
        enc.encode(getSessionSecret()),
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["verify"]
      );

      const isValid = await crypto.subtle.verify("HMAC", key, Buffer.from(hexSig, "hex"), enc.encode(b64));
      if (!isValid) {
        return { valid: false, error: "Invalid signature" };
      }
      return parseValidatedPayload(b64);
    } catch (err: unknown) {
      return { valid: false, error: err instanceof Error ? err.message : "Invalid token" };
    }
  }

  return parseLegacyTestToken(token) ?? { valid: false, error: "Unrecognized or invalid session format" };
}
