import net from "node:net";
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

/**
 * In-process sliding-window rate limiter for protecting endpoints from DDoS & abuse.
 */
export function checkRateLimit(
  identifier: string,
  maxRequests: number = RATE_LIMIT_CONSTANTS.DEFAULT_MAX_REQUESTS,
  windowMs: number = RATE_LIMIT_CONSTANTS.DEFAULT_WINDOW_MS
): RateLimitResult {
  const now = Date.now();
  let entry = rateLimitMap.get(identifier);

  if (!entry || entry.resetAt <= now) {
    if (!entry && rateLimitMap.size >= MAX_RATE_LIMIT_ENTRIES) {
      for (const [k, v] of rateLimitMap.entries()) {
        if (v.resetAt <= now) rateLimitMap.delete(k);
        if (rateLimitMap.size < MAX_RATE_LIMIT_ENTRIES) break;
      }
      if (rateLimitMap.size >= MAX_RATE_LIMIT_ENTRIES) {
        const oldest = rateLimitMap.keys().next().value;
        if (oldest) rateLimitMap.delete(oldest);
      }
    }
    entry = { count: 1, resetAt: now + windowMs };
    rateLimitMap.set(identifier, entry);
    return {
      allowed: true,
      remaining: maxRequests - 1,
      resetSeconds: Math.ceil(windowMs / 1000),
    };
  }

  entry.count++;

  if (entry.count > maxRequests) {
    return {
      allowed: false,
      remaining: 0,
      resetSeconds: Math.ceil((entry.resetAt - now) / 1000),
    };
  }

  return {
    allowed: true,
    remaining: maxRequests - entry.count,
    resetSeconds: Math.ceil((entry.resetAt - now) / 1000),
  };
}

/**
 * Persistent SQLite sliding-window rate limiter:
 * Survives process restarts and multi-instance scaling.
 */
export async function checkPersistentRateLimit(
  identifier: string,
  maxRequests: number = RATE_LIMIT_CONSTANTS.DEFAULT_MAX_REQUESTS,
  windowMs: number = RATE_LIMIT_CONSTANTS.DEFAULT_WINDOW_MS
): Promise<RateLimitResult> {
  const now = new Date();
  const resetTime = new Date(now.getTime() + windowMs);

  try {
    const existing = await prisma.rateLimitRecord.findUnique({
      where: { key: identifier },
    });

    if (!existing || existing.resetAt <= now) {
      await prisma.rateLimitRecord.upsert({
        where: { key: identifier },
        create: {
          key: identifier,
          count: 1,
          resetAt: resetTime,
        },
        update: {
          count: 1,
          resetAt: resetTime,
        },
      });

      return {
        allowed: true,
        remaining: maxRequests - 1,
        resetSeconds: Math.ceil(windowMs / 1000),
      };
    }

    if (existing.count >= maxRequests) {
      const resetSeconds = Math.max(
        1,
        Math.ceil((existing.resetAt.getTime() - now.getTime()) / 1000)
      );
      return {
        allowed: false,
        remaining: 0,
        resetSeconds,
      };
    }

    const updated = await prisma.rateLimitRecord.update({
      where: { key: identifier },
      data: { count: { increment: 1 } },
    });

    const resetSeconds = Math.max(
      1,
      Math.ceil((updated.resetAt.getTime() - now.getTime()) / 1000)
    );

    return {
      allowed: true,
      remaining: Math.max(0, maxRequests - updated.count),
      resetSeconds,
    };
  } catch {
    // Graceful fallback to fast in-memory rate limiter if database is busy
    return checkRateLimit(identifier, maxRequests, windowMs);
  }
}

/**
 * Extracts and validates client IP identifier from standard proxy headers.
 */
export function getClientIp(req: Request): string {
  const forwarded = req.headers.get("x-forwarded-for");
  if (forwarded) {
    const candidate = forwarded.split(",")[0].trim();
    if (net.isIP(candidate)) {
      return candidate;
    }
  }
  const realIp = req.headers.get("x-real-ip")?.trim();
  if (realIp && net.isIP(realIp)) {
    return realIp;
  }
  return "127.0.0.1";
}
