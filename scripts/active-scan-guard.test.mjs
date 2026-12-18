import assert from "node:assert/strict";
import { test } from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { createActiveScanGuard, scanAuthorizationDecision } from "../src/lib/scanner/activeScanGuard.ts";
import { runningScanScopeWhere } from "../src/lib/scanner/scanStartPolicy.ts";

function deferred() {
  let resolve;
  const promise = new Promise((done) => { resolve = done; });
  return { promise, resolve };
}

test("successful checks allow work and normal stop does not abort it", async () => {
  let calls = 0;
  const guard = createActiveScanGuard({ authorize: async () => { calls++; return true; }, intervalMs: 1000 });
  try {
    await guard.check();
    await guard.check();
    assert.equal(calls, 2);
    assert.equal(guard.signal.aborted, false);
  } finally { guard.stop(); }
  assert.equal(guard.signal.aborted, false);
  await assert.rejects(guard.check());
});

test("denial and lookup failure abort active work", async () => {
  for (const authorize of [async () => false, async () => { throw new Error("lookup failed"); }]) {
    const guard = createActiveScanGuard({ authorize });
    try {
      await assert.rejects(guard.check(), /authorization or job scope/);
      assert.equal(guard.signal.aborted, true);
    } finally { guard.stop(); }
  }
});

test("a stalled lookup denies on deadline and cannot authorize later", async () => {
  const lookup = deferred();
  const guard = createActiveScanGuard({ authorize: () => lookup.promise, authorizationMs: 10 });
  try {
    await assert.rejects(guard.check(), /authorization or job scope/);
    lookup.resolve(true);
    await assert.rejects(guard.check());
    assert.equal(guard.signal.aborted, true);
  } finally { guard.stop(); }
});

test("concurrent explicit and periodic checks share one lookup", async () => {
  let calls = 0;
  const lookup = deferred();
  const guard = createActiveScanGuard({ authorize: () => { calls++; return lookup.promise; }, intervalMs: 5, authorizationMs: 500 });
  try {
    const a = guard.check();
    const b = guard.check();
    await delay(25);
    assert.equal(calls, 1);
    lookup.resolve(true);
    await Promise.all([a, b]);
  } finally { guard.stop(); }
});

test("periodic checks detect revocation during pending work", async () => {
  let allowed = true;
  const guard = createActiveScanGuard({ authorize: async () => allowed, intervalMs: 5 });
  try {
    await guard.check();
    allowed = false;
    const aborted = new Promise((resolve) => guard.signal.addEventListener("abort", resolve, { once: true }));
    await Promise.race([aborted, delay(250).then(() => assert.fail("revocation not detected"))]);
    assert.equal(guard.signal.aborted, true);
  } finally { guard.stop(); }
});

test("client abort interrupts a pending decision and stops polling", async () => {
  const parent = new AbortController();
  const lookup = deferred();
  let calls = 0;
  const guard = createActiveScanGuard({ parent: parent.signal, authorize: () => { calls++; return lookup.promise; }, intervalMs: 5 });
  try {
    const result = guard.check();
    await Promise.resolve();
    parent.abort(new Error("client disconnected"));
    await assert.rejects(result, /client disconnected/);
    lookup.resolve(true);
    await delay(20);
    assert.equal(calls, 1);
  } finally { guard.stop(); }
});

test("normal stop cancels an in-flight decision without revoking a completed operation", async () => {
  const lookup = deferred();
  const guard = createActiveScanGuard({ authorize: () => lookup.promise });
  const result = guard.check();
  guard.stop();
  await assert.rejects(result);
  lookup.resolve(false);
  assert.equal(guard.signal.aborted, false);
});

test("admission deadline rejects stalled and failed decisions", async () => {
  const signal = new AbortController().signal;
  assert.equal(await scanAuthorizationDecision(() => new Promise(() => {}), signal, 10), false);
  assert.equal(await scanAuthorizationDecision(async () => { throw new Error("failure"); }, signal), false);
});

test("active scope matches original job, target, URL, profile and workspace", () => {
  assert.deepEqual(runningScanScopeWhere({ scanJobId: "job", targetId: "target", targetUrl: "https://fixture.example.test", workspaceId: "ws", profile: "FAST_RECON" }), {
    id: "job", targetId: "target", profile: "FAST_RECON", status: "RUNNING", target: { workspaceId: "ws", url: "https://fixture.example.test" },
  });
});
