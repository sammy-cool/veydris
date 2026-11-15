import crypto from "node:crypto";

export interface OastCanaryToken {
  tokenId: string;
  vulnerabilityType: string;
  targetUrl: string;
  createdAt: number;
  expiresAt: number;
  callbackUrl: string;
}

export interface OastInteraction {
  tokenId: string;
  interactionType: "HTTP" | "DNS";
  remoteAddress?: string;
  headers?: Record<string, string>;
  receivedAt: number;
}

const globalOast = globalThis as unknown as {
  __veydris_oast_tokens?: Map<string, OastCanaryToken>;
  __veydris_oast_interactions?: Map<string, OastInteraction[]>;
};

const tokens = globalOast.__veydris_oast_tokens ?? new Map<string, OastCanaryToken>();
const interactions = globalOast.__veydris_oast_interactions ?? new Map<string, OastInteraction[]>();

if (process.env.NODE_ENV !== "production") {
  globalOast.__veydris_oast_tokens = tokens;
  globalOast.__veydris_oast_interactions = interactions;
}

/**
 * Out-of-Band Application Security Testing (OAST) Canary Manager
 * Generates unique correlation tokens to verify blind SSRF and blind injection vectors
 * without relying on paid external services.
 */
export class OastManager {
  /**
   * Generates a one-time canary correlation token.
   */
  public static createCanaryToken(
    vulnerabilityType: string,
    targetUrl: string,
    ttlSeconds = 300,
    baseUrl = process.env.RENDER_EXTERNAL_URL || process.env.NEXT_PUBLIC_APP_URL || "https://veydris.onrender.com"
  ): OastCanaryToken {
    const rawId = crypto.randomBytes(16).toString("hex");
    const tokenId = `vyd-oast-${rawId}`;
    const now = Date.now();

    const token: OastCanaryToken = {
      tokenId,
      vulnerabilityType,
      targetUrl,
      createdAt: now,
      expiresAt: now + ttlSeconds * 1000,
      callbackUrl: `${baseUrl}/api/oast/callback?token=${tokenId}`,
    };

    tokens.set(tokenId, token);
    return token;
  }

  /**
   * Registers a received out-of-band interaction from a target application.
   */
  public static recordInteraction(
    tokenId: string,
    interactionType: "HTTP" | "DNS" = "HTTP",
    remoteAddress?: string,
    headers?: Record<string, string>
  ): boolean {
    const token = tokens.get(tokenId);
    if (!token) return false;

    if (Date.now() > token.expiresAt) {
      tokens.delete(tokenId);
      return false;
    }

    const current = interactions.get(tokenId) || [];
    current.push({
      tokenId,
      interactionType,
      remoteAddress,
      headers,
      receivedAt: Date.now(),
    });
    interactions.set(tokenId, current);
    return true;
  }

  /**
   * Checks if an out-of-band interaction was received for a token.
   */
  public static verifyCallback(tokenId: string): { verified: boolean; interactionCount: number; interactions: OastInteraction[] } {
    const list = interactions.get(tokenId) || [];
    return {
      verified: list.length > 0,
      interactionCount: list.length,
      interactions: list,
    };
  }

  /**
   * Cleans up expired canary tokens.
   */
  public static pruneExpiredTokens(): number {
    const now = Date.now();
    let count = 0;
    for (const [id, token] of tokens.entries()) {
      if (now > token.expiresAt) {
        tokens.delete(id);
        interactions.delete(id);
        count++;
      }
    }
    return count;
  }
}
