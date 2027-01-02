import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { observeDnsControl } from "@/lib/security/controlDns";

const { resolveTxt, cancel, resolverCreated } = vi.hoisted(() => ({
  resolveTxt: vi.fn<(_name: string) => Promise<string[][]>>(),
  cancel: vi.fn(),
  resolverCreated: vi.fn(),
}));

vi.mock("node:dns/promises", () => ({
  Resolver: class {
    constructor(options: { timeout: number; tries: number }) {
      resolverCreated(options);
    }

    resolveTxt = resolveTxt;
    cancel = cancel;
  },
}));

const hostname = "app.example.test";
const nonce = "fixture-nonce";

beforeEach(() => {
  vi.resetAllMocks();
  vi.useFakeTimers();
});

afterEach(() => vi.useRealTimers());

describe("DNS control observation", () => {
  it.each([undefined, "other.example.test"])("rejects a host outside the allowlist (%s) before creating a resolver", async (configured) => {
    await expect(observeDnsControl(hostname, nonce, configured)).rejects.toThrow("DNS verification unavailable for this hostname.");
    expect(resolverCreated).not.toHaveBeenCalled();
    expect(vi.getTimerCount()).toBe(0);
  });

  it("accepts an exact TXT value split into chunks and clears the deadline", async () => {
    resolveTxt.mockResolvedValue([["unrelated"], ["veydris-control=", nonce]]);

    await expect(observeDnsControl(hostname, nonce, hostname)).resolves.toBe(true);
    expect(resolverCreated).toHaveBeenCalledExactlyOnceWith({ timeout: 2000, tries: 1 });
    expect(resolveTxt).toHaveBeenCalledExactlyOnceWith(`_veydris-control.${hostname}.`);
    expect(vi.getTimerCount()).toBe(0);
    expect(cancel).not.toHaveBeenCalled();
  });

  it("rejects TXT values split across separate records", async () => {
    resolveTxt.mockResolvedValue([["veydris-control="], [nonce]]);

    await expect(observeDnsControl(hostname, nonce, hostname)).resolves.toBe(false);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("rejects excess lookups and makes capacity available when a lookup fails", async () => {
    const lookups = Array.from({ length: 4 }, () => Promise.withResolvers<string[][]>());
    for (const lookup of lookups) resolveTxt.mockReturnValueOnce(lookup.promise);
    const observations = lookups.map(() => observeDnsControl(hostname, nonce, hostname));

    try {
      await expect(observeDnsControl(hostname, nonce, hostname)).rejects.toThrow("DNS verification busy.");
      expect(resolverCreated).toHaveBeenCalledTimes(4);

      const error = new Error("Resolver unavailable");
      lookups[0].reject(error);
      await expect(observations[0]).rejects.toBe(error);
      expect(vi.getTimerCount()).toBe(3);

      resolveTxt.mockResolvedValueOnce([[`veydris-control=${nonce}`]]);
      await expect(observeDnsControl(hostname, nonce, hostname)).resolves.toBe(true);
      expect(resolverCreated).toHaveBeenCalledTimes(5);
    } finally {
      for (const lookup of lookups) lookup.resolve([]);
      await Promise.allSettled(observations);
    }
    expect(vi.getTimerCount()).toBe(0);
  });

  it("cancels a pending lookup at the deadline and propagates the resolver error", async () => {
    const lookup = Promise.withResolvers<string[][]>();
    const error = new Error("Lookup cancelled");
    resolveTxt.mockReturnValue(lookup.promise);
    cancel.mockImplementation(() => lookup.reject(error));

    const observation = observeDnsControl(hostname, nonce, hostname);
    try {
      await vi.advanceTimersByTimeAsync(4999);
      expect(cancel).not.toHaveBeenCalled();

      await Promise.all([expect(observation).rejects.toBe(error), vi.advanceTimersByTimeAsync(1)]);
      expect(cancel).toHaveBeenCalledExactlyOnceWith();
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      lookup.resolve([]);
      await Promise.allSettled([observation]);
    }
  });
});
