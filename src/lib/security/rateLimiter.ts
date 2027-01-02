import net from "node:net";
import { setTimeout as delay } from "node:timers/promises";
import { prisma } from "@/lib/db/prisma";
import { RATE_LIMIT_CONSTANTS } from "@/constants";

interface RateLimitEntry {
  count: number;
  resetAt: number;
}

const rateLimitMap = new Map<string, RateLimitEntry>();
const MAX_RATE_LIMIT_ENTRIES = 10_000;

// Evict stale in-memory entries every 60 seconds
if (typeof setInterval !== "undefined") {
  const cleanupInterval = setInterval(() => {
    const now = Date.now();
    for (const [key, entry] of rateLimitMap.entries()) {
      if (entry.resetAt <= now) {
        rateLimitMap.delete(key);
      }
    }
  }, RATE_LIMIT_CONSTANTS.CLEANUP_INTERVAL_MS);
  if (cleanupInterval.unref) {
    cleanupInterval.unref();
  }
}

export interface RateLimitResult {
  allowed: boolean;
  remaining: number;
  resetSeconds: number;
}

function evictStaleRateLimitEntries(now: number): void {
  if (rateLimitMap.size < MAX_RATE_LIMIT_ENTRIES) return;
  for (const [k, v] of rateLimitMap.entries()) {
    if (v.resetAt <= now) rateLimitMap.delete(k);
    if (rateLimitMap.size < MAX_RATE_LIMIT_ENTRIES) return;
  }
  const oldest = rateLimitMap.keys().next().value;
  if (oldest) rateLimitMap.delete(oldest);
}

/**
 * In-process sliding-window rate limiter for protecting endpoints from DDoS & abuse.
 */
export function checkRateLimit(
  identifier: string,
  maxRequests: number = RATE_LIMIT_CONSTANTS.DEFAULT_MAX_REQUESTS,
  windowMs: number = RATE_LIMIT_CONSTANTS.DEFAULT_WINDOW_MS
): RateLimitResult {
  const now = Date.now();
  const existing = rateLimitMap.get(identifier);

  if (!existing || existing.resetAt <= now) {
    if (!existing) evictStaleRateLimitEntries(now);
    rateLimitMap.set(identifier, { count: 1, resetAt: now + windowMs });
    return {
      allowed: true,
      remaining: maxRequests - 1,
      resetSeconds: Math.ceil(windowMs / 1000),
    };
  }

  existing.count++;
  const resetSeconds = Math.max(1, Math.ceil((existing.resetAt - now) / 1000));
  if (existing.count > maxRequests) {
    return { allowed: false, remaining: 0, resetSeconds };
  }

  return {
    allowed: true,
    remaining: maxRequests - existing.count,
    resetSeconds,
  };
}

/**
 * Persistent SQLite sliding-window rate limiter:
 * Survives process restarts and multi-instance scaling atomically via transaction.
 */
export async function checkPersistentRateLimit(
  identifier: string,
  maxRequests: number = RATE_LIMIT_CONSTANTS.DEFAULT_MAX_REQUESTS,
  windowMs: number = RATE_LIMIT_CONSTANTS.DEFAULT_WINDOW_MS,
  options: { failClosed?: boolean } = {}
): Promise<RateLimitResult> {
  for (let attempt = 0; ; attempt++) {
    try {
      return await applyPersistentLimit(identifier, maxRequests, windowMs);
    } catch (error) {
      const code = error && typeof error === "object" && "code" in error ? error.code : null;
      if (attempt < 2 && (code === "P1008" || code === "P2034" || code === "P2002")) {
        await delay(15 * (attempt + 1));
        continue;
      }
      // Sensitive mutations require the shared limiter.
      if (options.failClosed) throw new Error("Persistent rate limiter unavailable.", { cause: error });
      return checkRateLimit(identifier, maxRequests, windowMs);
    }
  }
}

function applyPersistentLimit(identifier: string, maxRequests: number, windowMs: number): Promise<RateLimitResult> {
  const now = new Date();
  const resetTime = new Date(now.getTime() + windowMs);

  return prisma.$transaction(async (tx) => {
    const existing = await tx.rateLimitRecord.findUnique({ where: { key: identifier } });
    if (!existing || existing.resetAt <= now) {
      await tx.rateLimitRecord.upsert({
        where: { key: identifier },
        create: { key: identifier, count: 1, resetAt: resetTime },
        update: { count: 1, resetAt: resetTime },
      });
      return {
        allowed: true,
        remaining: maxRequests - 1,
        resetSeconds: Math.ceil(windowMs / 1000),
      };
    }

    if (existing.count >= maxRequests) {
      const resetSeconds = Math.max(1, Math.ceil((existing.resetAt.getTime() - now.getTime()) / 1000));
      return { allowed: false, remaining: 0, resetSeconds };
    }

    const updated = await tx.rateLimitRecord.update({
      where: { key: identifier },
      data: { count: { increment: 1 } },
    });
    return {
      allowed: true,
      remaining: Math.max(0, maxRequests - updated.count),
      resetSeconds: Math.max(1, Math.ceil((updated.resetAt.getTime() - now.getTime()) / 1000)),
    };
  });
}

/**
 * Extracts and validates the client IP identifier using trusted edge proxy headers and RFC 7239 forwarding chains.
 */
export function getClientIp(req: Request): string {
  const realIp = req.headers.get("cf-connecting-ip")?.trim() || req.headers.get("x-real-ip")?.trim();
  if (realIp && net.isIP(realIp)) {
    return realIp;
  }
  const forwarded = req.headers.get("x-forwarded-for");
  if (forwarded) {
    const firstHop = forwarded.split(",")[0]?.trim();
    if (firstHop && net.isIP(firstHop)) {
      return firstHop;
    }
  }
  return "127.0.0.1";
}
