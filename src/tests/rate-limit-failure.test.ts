import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { checkPersistentRateLimit, checkRateLimit } from "@/lib/security/rateLimiter";

const { transaction, delay } = vi.hoisted(() => ({
  transaction: vi.fn(),
  delay: vi.fn<(_milliseconds: number) => Promise<void>>(),
}));

vi.mock("@/lib/db/prisma", () => ({ prisma: { $transaction: transaction } }));
vi.mock("node:timers/promises", () => ({ setTimeout: delay }));

beforeEach(() => {
  transaction.mockReset();
  delay.mockReset().mockResolvedValue(undefined);
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(0);
});

afterEach(() => vi.useRealTimers());

describe("persistent rate limiter failure handling", () => {
  it.each(["P1008", "P2034", "P2002"])("recovers a %s error on the second retry", async (code) => {
    const rejection = Object.assign(new Error("Temporary storage failure"), { code });
    const sharedLimit = { allowed: false, remaining: 0, resetSeconds: 4 };
    transaction.mockRejectedValueOnce(rejection).mockRejectedValueOnce(rejection).mockResolvedValueOnce(sharedLimit);

    await expect(checkPersistentRateLimit(`retry-${code}`, 2, 5000)).resolves.toEqual(sharedLimit);
    expect(transaction).toHaveBeenCalledTimes(3);
    expect(delay.mock.calls).toEqual([[15], [30]]);
  });

  it("fails closed after retry exhaustion and preserves the final storage error", async () => {
    const firstError = Object.assign(new Error("Database contention"), { code: "P2034" });
    const finalError = Object.assign(new Error("Database timed out"), { code: "P1008" });
    transaction.mockRejectedValueOnce(firstError).mockRejectedValueOnce(firstError).mockRejectedValueOnce(finalError);

    const key = "exhausted-sensitive-write";
    await expect(checkPersistentRateLimit(key, 1, 5000, { failClosed: true })).rejects.toMatchObject({
      message: "Persistent rate limiter unavailable.",
      cause: finalError,
    });
    expect(transaction).toHaveBeenCalledTimes(3);
    expect(delay.mock.calls).toEqual([[15], [30]]);
    expect(checkRateLimit(key, 1, 5000)).toEqual({ allowed: true, remaining: 0, resetSeconds: 5 });
  });

  it("enforces the local quota and resets its window during a sustained retryable outage", async () => {
    transaction.mockRejectedValue(Object.assign(new Error("Database timed out"), { code: "P1008" }));
    const key = "exhausted-read-fallback";

    await expect(checkPersistentRateLimit(key, 1, 2000)).resolves.toEqual({ allowed: true, remaining: 0, resetSeconds: 2 });
    vi.setSystemTime(1999);
    await expect(checkPersistentRateLimit(key, 1, 2000)).resolves.toEqual({ allowed: false, remaining: 0, resetSeconds: 1 });
    vi.setSystemTime(2000);
    await expect(checkPersistentRateLimit(key, 1, 2000)).resolves.toEqual({ allowed: true, remaining: 0, resetSeconds: 2 });
    expect(transaction).toHaveBeenCalledTimes(9);
    expect(delay.mock.calls).toEqual([[15], [30], [15], [30], [15], [30]]);
  });
});
