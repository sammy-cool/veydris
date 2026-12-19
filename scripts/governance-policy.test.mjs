import assert from "node:assert/strict";
import { test } from "node:test";
import { readFileSync } from "node:fs";
import { allowsGovernanceMutation, explicitDisabled, keyRoleLabel, memberChangeAllowed } from "../src/lib/auth/governancePolicy.ts";

const request = (headers = {}, signal) => new Request("https://workspace.example.test/api/keys", { method: "POST", headers, signal });
const admin = { role: "ADMIN", disabled: false };
const operator = { role: "OPERATOR", disabled: false };

test("governance mutations require human session credentials", () => {
  assert.equal(allowsGovernanceMutation(request(), "internal_session"), true);
  for (const source of ["api_key", "unauthenticated", "unknown"]) assert.equal(allowsGovernanceMutation(request(), source), false);
});
test("explicit foreign, opaque and sibling origins are denied", () => {
  for (const origin of ["null", "https://evil.example.test", "https://workspace.example.test.evil.test", "http://workspace.example.test"]) {
    assert.equal(allowsGovernanceMutation(request({ origin }), "internal_session"), false);
  }
  assert.equal(allowsGovernanceMutation(request({ origin: "https://workspace.example.test" }), "internal_session"), true);
});
test("cross-site metadata and cancellation deny mutation", () => {
  for (const site of ["cross-site", "same-site", "unknown"]) assert.equal(allowsGovernanceMutation(request({ "sec-fetch-site": site }), "internal_session"), false);
  const controller = new AbortController(); controller.abort();
  assert.equal(allowsGovernanceMutation(request({}, controller.signal), "internal_session"), false);
});
test("last active administrator is protected against demotion suspension and removal", () => {
  for (const change of [{ kind: "role", role: "AUDITOR" }, { kind: "disabled", disabled: true }, { kind: "delete" }]) {
    assert.equal(memberChangeAllowed(admin, change, false, 0), false);
    assert.equal(memberChangeAllowed(admin, change, false, 1), true);
    assert.equal(memberChangeAllowed(admin, change, true, 1), false);
  }
});
test("suspended accounts do not count as active administrators", () => {
  const suspended = { ...admin, disabled: true };
  assert.equal(memberChangeAllowed(suspended, { kind: "delete" }, false, 0), true);
  assert.equal(memberChangeAllowed(suspended, { kind: "disabled", disabled: false }, false, 0), true);
  assert.equal(memberChangeAllowed(operator, { kind: "disabled", disabled: true }, false, 0), true);
  assert.equal(memberChangeAllowed(operator, { kind: "revoke" }, true, 0), true);
});
test("invalid disabled values cannot become toggles", () => {
  for (const v of [null, "false", 0, {}, []]) assert.throws(() => explicitDisabled(v), /boolean/);
  assert.equal(explicitDisabled(false), false);
  assert.equal(explicitDisabled(true), true);
  assert.equal(explicitDisabled(undefined), undefined);
});
test("unknown stored roles are labelled invalid instead of silently normalized to operator or auditor", () => {
  for (const role of [null, "", " OWNER ", "ADMIN ", "ROOT", 1]) assert.equal(keyRoleLabel(role), "INVALID");
  assert.equal(keyRoleLabel("operator"), "OPERATOR");
  assert.equal(keyRoleLabel("ADMIN"), "ADMIN");
});
test("credential and audit route wiring retains explicit scope and noncached secret responses", () => {
  const source = p => readFileSync(new URL(`../${p}`, import.meta.url), "utf8");
  const keys = source("src/app/api/keys/route.ts");
  assert.match(keys, /randomBytes\(32\)/);
  assert.match(keys, /private, no-store/);
  assert.match(keys, /deleteApiKeyById\(id, rbac.auth.workspaceId/);
  const repository = source("src/lib/repositories/settingsRepository.ts");
  assert.match(repository, /\$transaction[\s\S]*tx\.apiKey\.create[\s\S]*tx\.auditLog\.create/);
  const auth = source("src/lib/auth/apiKeyValidator.ts");
  assert.match(auth, /matches\.length === 1/);
  const audit = source("src/lib/audit/auditLogger.ts");
  assert.match(audit, /Failed to query audit logs[\s\S]*throw error/);
});
