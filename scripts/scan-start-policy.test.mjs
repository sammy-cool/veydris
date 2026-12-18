import assert from "node:assert/strict";
import { test } from "node:test";
import { authorizeScanStart, canStartScan, queuedScanClaimWhere, scanFailureWhere } from "../src/lib/scanner/scanStartPolicy.ts";

const principal = { authenticated: true, workspaceId: "workspace-a", source: "internal_session", userRole: "OPERATOR", userId: "user-a", userEmail: "a@example.test" };
const key = { authenticated: true, workspaceId: "workspace-a", source: "api_key", userRole: "ADMIN", keyId: "key-a" };
const scope = { scanJobId: "job-a", targetId: "target-a", targetUrl: "https://example.test", workspaceId: "workspace-a", profile: "FAST_RECON" };

test("matches the original authorized principal, including identity, source and exact role", () => {
  assert.equal(canStartScan(principal, { ...principal }), true);
  assert.equal(canStartScan(key, { ...key }), true);
  for (const patch of [{ authenticated: false }, { workspaceId: "workspace-b" }, { source: "api_key" }, { userRole: "AUDITOR" }, { userRole: "ADMIN" }, { userId: "user-b" }, { userEmail: "b@example.test" }]) {
    assert.equal(canStartScan(principal, { ...principal, ...patch }), false);
  }
  assert.equal(canStartScan(key, { ...key, keyId: "key-b" }), false);
  for (const malformed of [{ ...key, keyId: undefined }, { ...principal, userEmail: undefined }, { ...principal, workspaceId: "" }, { ...principal, userRole: "AUDITOR" }]) {
    assert.equal(canStartScan(malformed, malformed), false);
  }
});

test("authorization denial or lookup failure never reaches the database claim", async () => {
  const claim = () => assert.fail("unexpected claim");
  assert.equal(await authorizeScanStart({ initial: principal, revalidate: async () => ({ ...principal, authenticated: false }), claim }), false);
  await assert.rejects(authorizeScanStart({ initial: principal, revalidate: async () => { throw new Error("lookup failed"); }, claim }), /lookup failed/);
});

test("pre-aborted and canceled pending authorization never claim a job", async () => {
  const controller = new AbortController();
  const claim = () => assert.fail("unexpected claim");
  controller.abort();
  await assert.rejects(authorizeScanStart({ initial: principal, signal: controller.signal, revalidate: () => assert.fail("unexpected lookup"), claim }), { name: "AbortError" });
  const waiting = new AbortController();
  await assert.rejects(authorizeScanStart({ initial: principal, signal: waiting.signal, revalidate: async () => { waiting.abort(); return principal; }, claim }), { name: "AbortError" });
});

test("successful authorization requires a successful conditional claim", async () => {
  const calls = [];
  const opts = { initial: principal, revalidate: async () => { calls.push("auth"); return principal; } };
  assert.equal(await authorizeScanStart({ ...opts, claim: async () => { calls.push("claim"); return false; } }), false);
  assert.equal(await authorizeScanStart({ ...opts, claim: async () => { calls.push("claim"); return true; } }), true);
  assert.deepEqual(calls, ["auth", "claim", "auth", "claim"]);
});

test("conditional claim binds queued status, job, target, profile, workspace and URL", () => {
  assert.deepEqual(queuedScanClaimWhere(scope), { id: "job-a", targetId: "target-a", profile: "FAST_RECON", status: "QUEUED", target: { workspaceId: "workspace-a", url: "https://example.test" } });
});

test("failure predicate cannot overwrite a terminal job or an unclaimed running job", () => {
  const expected = { id: "job-a", targetId: "target-a", profile: "FAST_RECON", target: { workspaceId: "workspace-a" } };
  assert.deepEqual(scanFailureWhere(scope, false), { ...expected, status: "QUEUED" });
  assert.deepEqual(scanFailureWhere(scope, true), { ...expected, status: "RUNNING" });
});
