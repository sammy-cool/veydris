import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { RATE_LIMIT_CONSTANTS } from "@/constants";

vi.mock("@/lib/db/prisma", () => ({ prisma: {} }));

const capacity = 10_000;
const liveWindow = 2 * RATE_LIMIT_CONSTANTS.CLEANUP_INTERVAL_MS;

describe("in-memory rate limit admission", () => {
  let checkRateLimit: typeof import("@/lib/security/rateLimiter").checkRateLimit;

  beforeEach(async () => {
    vi.resetModules();
    vi.useFakeTimers();
    vi.setSystemTime(0);
    ({ checkRateLimit } = await import("@/lib/security/rateLimiter"));
  });

  afterEach(() => vi.useRealTimers());

  function fillRemainingEntries(occupied: number) {
    for (let index = occupied; index < capacity; index++) {
      checkRateLimit(`fixture-${index}`, 1, liveWindow);
    }
  }

  it("evicts the oldest entry when admitting a new identifier into a full map of live entries", () => {
    checkRateLimit("oldest", 1, liveWindow);
    checkRateLimit("next-oldest", 1, liveWindow);
    fillRemainingEntries(2);

    expect(checkRateLimit("new", 1, liveWindow).allowed).toBe(true);
    expect(checkRateLimit("next-oldest", 1, liveWindow).allowed).toBe(false);
    expect(checkRateLimit("oldest", 1, liveWindow).allowed).toBe(true);
  });

  it("reclaims an expired entry at its reset boundary before evicting any live entry", () => {
    checkRateLimit("oldest-live", 1, liveWindow);
    checkRateLimit("short-lived", 1, 1000);
    fillRemainingEntries(2);
    vi.setSystemTime(1000);

    expect(checkRateLimit("new", 1, liveWindow).allowed).toBe(true);
    expect(checkRateLimit("oldest-live", 1, liveWindow).allowed).toBe(false);
  });

  it("admits a renewed identifier as a new entry after the scheduled cleanup", () => {
    const cleanupInterval = RATE_LIMIT_CONSTANTS.CLEANUP_INTERVAL_MS;
    checkRateLimit("short-lived", 1, cleanupInterval);
    checkRateLimit("oldest-live", 1, liveWindow);
    fillRemainingEntries(2);
    vi.advanceTimersByTime(cleanupInterval);

    expect(checkRateLimit("short-lived", 1, liveWindow).allowed).toBe(true);
    expect(checkRateLimit("new", 1, liveWindow).allowed).toBe(true);
    // If cleanup left the expired entry in place, renewal would retain its oldest position.
    expect(checkRateLimit("short-lived", 1, liveWindow).allowed).toBe(false);
  });
});

describe("client identifier header precedence", () => {
  it.each([
    {
      name: "the Cloudflare address ahead of the real IP and forwarded chain",
      cloudflare: " 2001:db8::5 ",
      expected: "2001:db8::5",
    },
    {
      name: "the real IP when the Cloudflare header is blank",
      cloudflare: " ",
      expected: "192.0.2.10",
    },
    {
      name: "the first forwarded hop when the selected edge address is invalid",
      cloudflare: "invalid",
      expected: "198.51.100.20",
    },
  ])("uses $name", async ({ cloudflare, expected }) => {
    const { getClientIp } = await import("@/lib/security/rateLimiter");
    const request = new Request("https://app.invalid", {
      headers: {
        "cf-connecting-ip": cloudflare,
        "x-real-ip": "192.0.2.10",
        "x-forwarded-for": "198.51.100.20, 203.0.113.30",
      },
    });
    expect(getClientIp(request)).toBe(expected);
  });

  it("defaults to loopback when the request has no client address headers", async () => {
    const { getClientIp } = await import("@/lib/security/rateLimiter");
    expect(getClientIp(new Request("https://app.invalid"))).toBe("127.0.0.1");
  });
});
