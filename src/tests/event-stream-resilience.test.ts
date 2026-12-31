import { afterEach, expect, it, vi } from "vitest";
import { createAuthorizedEventStream, EVENT_STREAM_LIMITS } from "@/lib/events/authorizedEventStream";

function stream(authorize = async () => true) {
  const abort = new AbortController();
  const dispose = vi.fn();
  let send!: (event: { workspaceId: string; type: string }) => void;
  const reader = createAuthorizedEventStream({
    workspaceId: "shop", signal: abort.signal, authorize, heartbeatMs: 100,
    subscribe(listener) { send = listener; return dispose; },
  }).getReader();
  return { reader, send, dispose, abort };
}
afterEach(() => { vi.useRealTimers(); });
it("reauthorizes idle heartbeats and tears down the subscription exactly once on disconnect", async () => {
  vi.useFakeTimers();
  const authorize = vi.fn(async () => true);
  const { reader, abort, dispose } = stream(authorize);
  await reader.read();
  await vi.advanceTimersByTimeAsync(100);
  expect(new TextDecoder().decode((await reader.read()).value)).toBe(": ping\n\n");
  expect(authorize).toHaveBeenCalledTimes(1);
  abort.abort();
  await expect(reader.read()).rejects.toThrow(/closed/);
  await vi.advanceTimersByTimeAsync(200);
  expect(authorize).toHaveBeenCalledTimes(1);
  expect(dispose).toHaveBeenCalledTimes(1);
});
it("discards queued data when a permission read rejects", async () => {
  const { reader, send, dispose } = stream(async () => { throw new Error("Database offline"); });
  await reader.read();
  send({ workspaceId: "shop", type: "UPDATE" });
  await expect(reader.read()).rejects.toThrow(/closed/);
  expect(dispose).toHaveBeenCalledOnce();
});
it("closes a slow subscriber before it can read stale buffered records", async () => {
  const { reader, send, dispose } = stream();
  const event = { workspaceId: "shop", type: "x".repeat(20000) };
  send(event);
  send(event);
  await expect(reader.closed).rejects.toThrow(/closed/);
  expect(dispose).toHaveBeenCalledOnce();
});
it("bounds pending frames during a delayed authorization", async () => {
  const pending = Promise.withResolvers<boolean>();
  const { reader, send, dispose } = stream(() => pending.promise);
  for (let i = 0; i < EVENT_STREAM_LIMITS.pendingFrames + 2; i++) send({ workspaceId: "shop", type: "UPDATE" });
  pending.resolve(true);
  await expect(reader.read()).rejects.toThrow(/closed/);
  expect(dispose).toHaveBeenCalledOnce();
});
it("closes on non-serializable records without leaking the payload", async () => {
  const { reader, send, dispose } = stream();
  const event = { workspaceId: "shop", type: "UPDATE", value: BigInt(1) };
  send(event);
  await expect(reader.closed).rejects.toThrow(/closed/);
  expect(dispose).toHaveBeenCalledOnce();
});
