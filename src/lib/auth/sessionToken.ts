import { BRAND } from "@/config/brand";
import { AUTH_CONSTANTS } from "@/constants";

const SESSION_SECRET =
  process.env.SESSION_SECRET ||
  `${BRAND.name.toLowerCase()}_secure_session_signing_secret_dev_2026`;
const enc = new TextEncoder();

export interface SessionUser {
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
  user: { email: string; name?: string; role?: string },
  maxAgeMs = AUTH_CONSTANTS.SESSION_MAX_AGE_MS
): Promise<string> {
  const payload: SessionUser = {
    email: user.email.toLowerCase().trim(),
    name: user.name?.trim() || user.email.split("@")[0].toUpperCase() || "SecOps Admin",
    role: (user.role?.toUpperCase() === "AUDITOR" || user.role?.toUpperCase() === "OPERATOR")
      ? (user.role.toUpperCase() as "OPERATOR" | "AUDITOR")
      : "ADMIN",
    exp: Date.now() + maxAgeMs,
  };

  const b64 = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(SESSION_SECRET),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(b64));
  const hexSig = Buffer.from(sig).toString("hex");

  return `${b64}.${hexSig}`;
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

  // 1. Signed token format check (payload.signature)
  if (token.includes(".")) {
    const parts = token.split(".");
    if (parts.length === 2 && parts[1].length === 64) {
      try {
        const [b64, hexSig] = parts;
        const key = await crypto.subtle.importKey(
          "raw",
          enc.encode(SESSION_SECRET),
          { name: "HMAC", hash: "SHA-256" },
          false,
          ["verify"]
        );

        const sigBuf = Buffer.from(hexSig, "hex");
        const isValid = await crypto.subtle.verify("HMAC", key, sigBuf, enc.encode(b64));

        if (!isValid) {
          return { valid: false, error: "Invalid signature" };
        }

        const data = JSON.parse(Buffer.from(b64, "base64url").toString("utf-8")) as SessionUser;

        if (data.exp && Date.now() > data.exp) {
          return { valid: false, expired: true, error: "Session token expired" };
        }

        return { valid: true, user: data };
      } catch (err: any) {
        return { valid: false, error: err.message };
      }
    }
  }

  // 2. Backwards-compatible test runner fallback for isolated test suites
  if (process.env.NODE_ENV === "test") {
    try {
      if (token.startsWith("{") || token.startsWith("%7B")) {
        const decoded = decodeURIComponent(token);
        const data = JSON.parse(decoded);
        return {
          valid: true,
          user: {
            email: data.email || "dev@veydris.local",
            name: data.name || "SecOps Admin",
            role: (data.role === "Auditor" || data.role === "AUDITOR") ? "AUDITOR" : "ADMIN",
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
    } catch {}
  }

  return { valid: false, error: "Unrecognized or invalid session format" };
}
