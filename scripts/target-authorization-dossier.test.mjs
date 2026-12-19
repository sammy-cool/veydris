import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { buildTargetAuthorizationDossier, matchesCurrentDossierScope } from "../src/lib/domain/targetAuthorizationDossier.ts";

const now = new Date("2026-01-01T12:00:00Z");
const scope = { workspaceId: "ws-test", targetId: "target-test", url: "https://example.test:8443/api", environment: "staging" };
const input = { scope, approvalReference: "SEC-123", ownerReference: "Platform Team", expiresOnUtc: "2026-01-08", confirmed: true };
const build = (overrides = {}) => buildTargetAuthorizationDossier({ ...input, ...overrides }, now);

test("draft binds exact inventory identity and explicitly grants no execution", () => {
  const draft = build();
  assert.equal(draft.ownershipStatus, "NOT_VERIFIED");
  assert.equal(draft.executionAuthorization, "NOT_GRANTED");
  assert.equal(draft.provenance, "LOCAL_USER_SUPPLIED_DRAFT");
  assert.deepEqual(draft.scope, { ...scope, targetUrl: scope.url, boundary: "EXACT_REGISTERED_URL_ONLY" });
  assert.deepEqual(draft.restrictions, { subdomainsIncluded: false, redirectsIncluded: false, networkExecutionAllowed: false });
  assert.equal(draft.expiresAt, "2026-01-08T00:00:00.000Z");
});

test("rejects incomplete scope and absent acknowledgement", () => {
  for (const changes of [{ workspaceId: "" }, { targetId: " " }, { environment: "unknown" }]) {
    assert.throws(() => build({ scope: { ...scope, ...changes } }), /registered target/);
  }
  assert.throws(() => build({ confirmed: false }), /Confirm/);
});

test("only explicit HTTPS URL without wildcard, credentials, query or fragment is accepted", () => {
  for (const url of ["http://example.test", "https://user:secret@example.test", "https://*.example.test", "https://example.test/?token=abc", "https://example.test/#fragment", "example.test", "https:example.test", "https://example.test/a\\b", "https://example.test/a b", "https://example.test/" + "x".repeat(2048)]) {
    assert.throws(() => build({ scope: { ...scope, url } }));
  }
  assert.equal(build({ scope: { ...scope, url: "https://EXAMPLE.test" } }).scope.targetUrl, "https://example.test/");
});

test("expiry is exclusive UTC, real date and bounded to 30 days", () => {
  for (const expiresOnUtc of ["2026-01-01", "2026-02-01", "2026-02-30", "2026-1-8", "invalid", "2026-01-08T00:00:00Z"]) {
    assert.throws(() => build({ expiresOnUtc }));
  }
  assert.equal(build({ expiresOnUtc: "2026-01-31" }).expiresAt, "2026-01-31T00:00:00.000Z");
});

test("references are bounded identifiers and cannot be credential URLs or multiline text", () => {
  for (const approvalReference of ["", " ", "https://example.test/token", "x\ny", "a".repeat(121)]) {
    assert.throws(() => build({ approvalReference }), /reference/);
  }
  assert.throws(() => build({ ownerReference: "" }), /reference/);
});

test("changed workspace, target, URL, environment or expiry invalidates local scope match", () => {
  const draft = build();
  assert.equal(matchesCurrentDossierScope(draft, scope, now), true);
  for (const change of [{ workspaceId: "another" }, { targetId: "another" }, { url: "https://example.test:8443/" }, { environment: "production" }]) {
    assert.equal(matchesCurrentDossierScope(draft, { ...scope, ...change }, now), false);
  }
  assert.equal(matchesCurrentDossierScope(draft, scope, new Date(draft.expiresAt)), false);
  assert.equal(matchesCurrentDossierScope(draft, scope, new Date(now.getTime() - 1)), false);
});

test("dossier UI only exports locally and scan admission is unchanged", () => {
  const source = (path) => readFileSync(new URL(`../${path}`, import.meta.url), "utf8");
  const ui = source("src/components/targets/TargetAuthorizationDossier.tsx");
  assert.doesNotMatch(ui, /\bfetch\s*\(|localStorage|sessionStorage|XMLHttpRequest/);
  assert.match(ui, /URL\.createObjectURL/);
  assert.match(ui, /targets\.filter\(\(item\) => item\.workspaceId === workspaceId\)/);
  const page = source("src/app/dashboard/targets/page.tsx");
  assert.match(page, /if \(!user\.loaded\)/);
  assert.match(page, /if \(!user\.workspaceId\)/);
  assert.match(page, /canAdmin && !busy && data\.items\.length > 0/);
  const policy = source("src/lib/scanner/scanAdmissionPolicy.ts");
  assert.doesNotMatch(policy, /[Dd]ossier/);
  assert.match(policy, /LIVE_SCAN_PAUSED/);
});
