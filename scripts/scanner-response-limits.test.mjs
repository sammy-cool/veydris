import assert from "node:assert/strict";
import { createServer } from "node:http";
import { once } from "node:events";
import { test } from "node:test";
import { readBoundedText, scannerDeadline, waitForScannerOperation } from "../src/lib/scanner/responseLimits.ts";

const encoder = new TextEncoder();

// Keep the event loop alive for Node's unref'ed AbortSignal timeout timers.
async function withClock(run) {
  const timer = setInterval(() => {}, 1000);
  try { await run(); } finally { clearInterval(timer); }
}

test("reads a complete body and releases its reader", async () => {
  const response = new Response("hello");
  assert.equal(await readBoundedText(response), "hello");
  assert.equal(response.body.locked, false);
  assert.equal(await readBoundedText(new Response(null)), "");
});

test("bounds UTF-8 bytes and cancels an oversized body", async () => {
  let cancelled = false;
  const stream = new ReadableStream({
    start(controller) { controller.enqueue(encoder.encode("ééextra")); },
    cancel() { cancelled = true; },
  });
  assert.equal(await readBoundedText(new Response(stream), 4), "éé");
  assert.equal(cancelled, true);
  assert.equal(stream.locked, false);
});

test("a stalled body fails even when stream cancellation never settles", { timeout: 2000 }, async () => {
  await withClock(async () => {
    let cancelled = false;
    const stream = new ReadableStream({
      start(controller) { controller.enqueue(encoder.encode("partial")); },
      cancel() { cancelled = true; return new Promise(() => {}); },
    });
    await assert.rejects(readBoundedText(new Response(stream), 100, 40), { name: "TimeoutError" });
    assert.equal(cancelled, true);
    assert.equal(stream.locked, false);
  });
});

test("preserves stream errors and validates resource limits", async () => {
  const error = new Error("stream failed");
  const stream = new ReadableStream({ start(controller) { controller.error(error); } });
  await assert.rejects(readBoundedText(new Response(stream)), (actual) => actual === error);
  for (const invalid of [0, -1, NaN, Infinity, 1.5, 1_000_001]) {
    await assert.rejects(readBoundedText(new Response("text"), invalid), RangeError);
  }
  for (const invalid of [0, -1, NaN, Infinity, 1.5, 60_001]) {
    assert.throws(() => scannerDeadline(invalid), RangeError);
  }
});

test("parent cancellation stops a pending preflight and skips already-aborted work", async () => {
  const parent = new AbortController();
  const signal = scannerDeadline(1000, parent.signal);
  let resolve;
  const pending = waitForScannerOperation(() => new Promise((done) => { resolve = done; }), signal);
  parent.abort(new Error("cancelled by user"));
  await assert.rejects(pending, /cancelled by user/);
  resolve("late result");
  await assert.rejects(waitForScannerOperation(() => assert.fail("must not start"), signal), /cancelled by user/);
});

test("deadline bounds a pending preflight and preserves successful/rejected results", { timeout: 2000 }, async () => {
  await withClock(async () => {
    assert.equal(await waitForScannerOperation(async () => 42, scannerDeadline(1000)), 42);
    await assert.rejects(waitForScannerOperation(async () => { throw new Error("lookup failed"); }, scannerDeadline(1000)), /lookup failed/);
    await assert.rejects(waitForScannerOperation(() => new Promise(() => {}), scannerDeadline(40)), { name: "TimeoutError" });
  });
});

test("actual loopback fetch deadline remains effective after response headers", { timeout: 5000 }, async () => {
  const server = createServer((_req, res) => {
    res.writeHead(200, { "Content-Type": "text/plain" });
    res.write("partial");
    // Intentionally no final chunk: only the local fixture is contacted.
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  try {
    const address = server.address();
    const signal = scannerDeadline(1000);
    const response = await fetch(`http://127.0.0.1:${address.port}`, { signal });
    assert.equal(response.status, 200);
    await assert.rejects(readBoundedText(response, 100, 3000), (error) =>
      signal.aborted && ["AbortError", "TimeoutError"].includes(error.name));
  } finally {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }
});
