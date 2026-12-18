import assert from "node:assert/strict";
import { test } from "node:test";
import { hasPersistentSessionClaims, resolveApiKeyScope, resolveSessionScope } from "../src/lib/auth/principalPolicy.ts";

const claims = { uid: "user-a", wid: "workspace-a", jti: "session-a", tv: 1, role: "ADMIN" };
const user = { id: "user-a", workspaceId: "workspace-a", role: "OPERATOR", disabled: false, tokenVersion: 1 };
const scope = (token, row, testMode = false) => resolveSessionScope(token, row, testMode, "fixture-workspace");

test("persistent sessions require every identity and revocation claim", () => {
  assert.equal(hasPersistentSessionClaims(claims), true);
  for (const key of ["uid", "wid", "jti", "tv"]) {
    const incomplete = { ...claims }; delete incomplete[key];
    assert.equal(hasPersistentSessionClaims(incomplete), false);
    assert.equal(scope(incomplete, user), null);
  }
  for (const tv of [-1, 0.5, Infinity, NaN, "1"]) assert.equal(hasPersistentSessionClaims({ ...claims, tv }), false);
  for (const wid of ["", " ", " workspace-a", "workspace-a "]) assert.equal(hasPersistentSessionClaims({ ...claims, wid }), false);
});

test("session uses the current stored role, not a stale higher privilege", () => {
  assert.deepEqual(scope(claims, user), { workspaceId: "workspace-a", role: "OPERATOR" });
  assert.deepEqual(scope(claims, { ...user, role: "AUDITOR" }), { workspaceId: "workspace-a", role: "AUDITOR" });
});

test("rejects stale workspace membership, user identity and token version", () => {
  for (const row of [{ ...user, workspaceId: "workspace-b" }, { ...user, id: "user-b" }, { ...user, tokenVersion: 2 }, { ...user, disabled: true }, null]) {
    assert.equal(scope(claims, row), null);
    assert.equal(scope(claims, row, true), null);
  }
});

test("does not assign invalid stored roles or missing workspaces to a default scope", () => {
  for (const role of ["", "UNKNOWN", null, undefined, " ADMIN "]) {
    assert.equal(scope(claims, { ...user, role }), null);
    assert.equal(resolveApiKeyScope({ workspaceId: "workspace-a", role }), null);
  }
  for (const workspaceId of ["", " ", null, undefined, " workspace-a "]) {
    assert.equal(scope(claims, { ...user, workspaceId }), null);
    assert.equal(resolveApiKeyScope({ workspaceId, role: "ADMIN" }), null);
  }
  assert.deepEqual(resolveApiKeyScope({ workspaceId: "workspace-a", role: "operator" }), { workspaceId: "workspace-a", role: "OPERATOR" });
});

test("only explicit test mode permits stateless fixtures, never a missing persisted user", () => {
  assert.equal(scope({ role: "ADMIN" }, null), null);
  assert.deepEqual(scope({ role: "ADMIN" }, null, true), { workspaceId: "fixture-workspace", role: "ADMIN" });
  assert.deepEqual(scope({ role: "AUDITOR", wid: "test-a" }, null, true), { workspaceId: "test-a", role: "AUDITOR" });
  assert.equal(scope({ role: "ADMIN", uid: "missing" }, null, true), null);
  assert.equal(scope({ role: "ADMIN", tv: 1 }, null, true), null);
  assert.equal(scope({ role: "INVALID" }, null, true), null);
  assert.equal(scope({ role: "ADMIN", wid: "" }, null, true), null);
});
