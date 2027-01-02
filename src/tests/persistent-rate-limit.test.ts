import { describe, it, expect, vi } from "vitest";
import { prisma } from "@/lib/db/prisma";
import { checkPersistentRateLimit, checkRateLimit } from "@/lib/security/rateLimiter";

describe("Category 1.3: Persistent Sliding Window Rate Limiting", () => {
  it("enforces in-memory fast tier sliding window rate limiting", () => {
    const testId = `mem_test_${Date.now()}`;
    const max = 3;

    expect(checkRateLimit(testId, max, 5000).allowed).toBe(true);
    expect(checkRateLimit(testId, max, 5000).allowed).toBe(true);
    expect(checkRateLimit(testId, max, 5000).allowed).toBe(true);
    // 4th request must be blocked
    const blocked = checkRateLimit(testId, max, 5000);
    expect(blocked.allowed).toBe(false);
    expect(blocked.remaining).toBe(0);
  });

  it("enforces persistent SQLite-backed rate limiting surviving state lookups", async () => {
    const testId = `persist_test_${Date.now()}`;
    const max = 3;
    const windowMs = 60000;

    const r1 = await checkPersistentRateLimit(testId, max, windowMs);
    expect(r1.allowed).toBe(true);
    expect(r1.remaining).toBe(2);

    const r2 = await checkPersistentRateLimit(testId, max, windowMs);
    expect(r2.allowed).toBe(true);
    expect(r2.remaining).toBe(1);

    const r3 = await checkPersistentRateLimit(testId, max, windowMs);
    expect(r3.allowed).toBe(true);
    expect(r3.remaining).toBe(0);

    // 4th request must be blocked in SQLite
    const r4 = await checkPersistentRateLimit(testId, max, windowMs);
    expect(r4.allowed).toBe(false);
    expect(r4.remaining).toBe(0);
  });

  it("reopens an exhausted persistent quota at the stored reset boundary", async () => {
    const key = "persistent-reset-boundary";
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-01-01T00:00:00Z"));
    try {
      const options = { failClosed: true };
      await expect(checkPersistentRateLimit(key, 1, 2000, options)).resolves.toEqual({ allowed: true, remaining: 0, resetSeconds: 2 });
      vi.advanceTimersByTime(1999);
      await expect(checkPersistentRateLimit(key, 1, 2000, options)).resolves.toEqual({ allowed: false, remaining: 0, resetSeconds: 1 });
      vi.advanceTimersByTime(1);
      await expect(checkPersistentRateLimit(key, 1, 2000, options)).resolves.toEqual({ allowed: true, remaining: 0, resetSeconds: 2 });
    } finally {
      vi.useRealTimers();
      await prisma.rateLimitRecord.deleteMany({ where: { key } });
    }
  });
});

it("fails closed on sensitive writes while retaining a local read quota during database outages", async () => {
  const transaction = vi.spyOn(prisma, "$transaction").mockRejectedValue(new Error("Storage unavailable"));
  try {
    const key = "read-fallback-" + crypto.randomUUID();
    await expect(checkPersistentRateLimit(key, 1, 60000, { failClosed: true })).rejects.toThrow("Persistent rate limiter unavailable");
    expect(await checkPersistentRateLimit(key, 1, 60000)).toMatchObject({ allowed: true, remaining: 0 });
    expect(await checkPersistentRateLimit(key, 1, 60000)).toMatchObject({ allowed: false, remaining: 0 });
  } finally {
    transaction.mockRestore();
  }
});
