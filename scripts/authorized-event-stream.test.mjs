import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { test } from "node:test";
import { createAuthorizedEventStream, EVENT_STREAM_LIMITS } from "../src/lib/events/authorizedEventStream.ts";

const decoder = new TextDecoder();
const event = (workspaceId = "workspace-a", data = { targetId: "target-a" }) => ({ workspaceId, type: "TARGET_UPDATED", data });
function fixture(authorize, options = {}) {
  const bus = new EventEmitter();
  const abort = new AbortController();
  const stream = createAuthorizedEventStream({
    workspaceId: "workspace-a", signal: abort.signal, authorize,
    subscribe(listener) {
      bus.on("event", listener);
      return () => bus.off("event", listener);
    }, ...options,
  });
  return { bus, abort, reader: stream.getReader(), emit: (value = event()) => bus.emit("event", value) };
}
async function read(reader) { return decoder.decode((await reader.read()).value); }
const rejected = (reader) => assert.rejects(reader.read(), /Workspace event stream closed/);
const tick = () => new Promise((resolve) => setImmediate(resolve));

test("only matching workspace events trigger fresh checks and preserve order", async () => {
  let checks = 0;
  const f = fixture(async () => { checks++; return true; });
  try {
    assert.match(await read(f.reader), /event: connected/);
    f.emit(event("other", { secret: "foreign" }));
    f.emit({ type: "TARGET_UPDATED", data: { secret: "unscoped" } });
    f.emit(event("workspace-a", { targetId: "first" }));
    f.emit(event("workspace-a", { targetId: "second" }));
    assert.match(await read(f.reader), /first/);
    assert.match(await read(f.reader), /second/);
    assert.equal(checks, 2);
  } finally { await f.reader.cancel(); }
  assert.equal(f.bus.listenerCount("event"), 0);
});

test("revocation denies new events and discards unread queued frames", async () => {
  let allowed = true;
  const f = fixture(async () => allowed);
  await read(f.reader);
  f.emit();
  await tick(); // First authorized frame is buffered but unread.
  allowed = false;
  f.emit();
  await tick();
  await rejected(f.reader);
  assert.equal(f.bus.listenerCount("event"), 0);
});

test("idle heartbeat revalidates and terminates on denial", { timeout: 2000 }, async () => {
  let allowed = true;
  const f = fixture(async () => allowed, { heartbeatMs: 10 });
  await read(f.reader);
  assert.match(await read(f.reader), /: ping/);
  allowed = false;
  await rejected(f.reader);
  assert.equal(f.bus.listenerCount("event"), 0);
});

test("lookup rejection and a stalled authorization fail closed", { timeout: 2000 }, async () => {
  for (const authorize of [async () => { throw new Error("private database error"); }, () => new Promise(() => {})]) {
    const f = fixture(authorize, { authorizationMs: 20 });
    await read(f.reader);
    f.emit();
    await rejected(f.reader);
    assert.equal(f.bus.listenerCount("event"), 0);
  }
});

test("cancellation detaches the listener and ignores in-flight authorization", async () => {
  let finish;
  const f = fixture(() => new Promise((resolve) => { finish = resolve; }));
  await read(f.reader);
  f.emit();
  await tick();
  await f.reader.cancel();
  finish(true);
  await tick();
  assert.equal(f.bus.listenerCount("event"), 0);
  assert.equal((await f.reader.read()).done, true);
});

test("pending-frame limit closes an overloaded stream without parallel lookups", async () => {
  let checks = 0;
  let finish;
  const f = fixture(() => { checks++; return new Promise((resolve) => { finish = resolve; }); });
  await read(f.reader);
  for (let i = 0; i < EVENT_STREAM_LIMITS.pendingFrames + 2; i++) f.emit();
  await rejected(f.reader);
  await tick();
  assert.equal(checks, 1);
  finish(true);
  assert.equal(f.bus.listenerCount("event"), 0);
});

test("byte limits reject oversized frames and disconnect slow readers", async () => {
  const oversized = fixture(async () => true);
  await read(oversized.reader);
  oversized.emit(event("workspace-a", { content: "x".repeat(EVENT_STREAM_LIMITS.bufferBytes) }));
  await rejected(oversized.reader);
  assert.equal(oversized.bus.listenerCount("event"), 0);
  const slow = fixture(async () => true);
  await read(slow.reader);
  const large = event("workspace-a", { content: "x".repeat(40_000) });
  slow.emit(large);
  await tick();
  slow.emit(large);
  await tick();
  await rejected(slow.reader);
  assert.equal(slow.bus.listenerCount("event"), 0);
});

test("already aborted requests never subscribe; later abort removes listeners", async () => {
  const abort = new AbortController();
  abort.abort();
  const early = fixture(async () => true, { signal: abort.signal });
  await rejected(early.reader);
  assert.equal(early.bus.listenerCount("event"), 0);
  const active = fixture(async () => true);
  await read(active.reader);
  active.abort.abort();
  await rejected(active.reader);
  assert.equal(active.bus.listenerCount("event"), 0);
});
