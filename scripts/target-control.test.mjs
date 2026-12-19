import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { controlHostname, controlDnsAllowed, controlState, controlTxtValue, matchesControlTxt, controlView, CONTROL_TTL_MS } from "../src/lib/domain/targetControlPolicy.ts";

const scope = { targetId: "target1", workspaceId: "ws1", url: "https://service.example.com/path", environment: "staging" };
const issuedAt = new Date("2026-12-19T00:00:00Z");
const challenge = { ...scope, hostname: "service.example.com", nonce: "a".repeat(64), issuedAt, expiresAt: new Date(+issuedAt + CONTROL_TTL_MS), observedAt: null, revokedAt: null };
const source = (name) => readFileSync(new URL(`../${name}`, import.meta.url), "utf8");

test("derives only the exact HTTPS DNS hostname", () => {
  assert.equal(controlHostname(scope.url), "service.example.com");
  for (const url of ["http://service.example.com", "https://127.0.0.1", "https://[::1]", "https://foo.local", "https://foo.internal", "https://localhost", "https://*.example.com", "https://user:pass@example.com", "https://example.com?x=1", "https://example.com#x", "https://example.com."]) assert.throws(() => controlHostname(url));
});
test("DNS checks default to disabled and exact allowlist matching", () => {
  assert.equal(controlDnsAllowed(challenge.hostname, undefined), false);
  assert.equal(controlDnsAllowed(challenge.hostname, "*.example.com,example.com"), false);
  assert.equal(controlDnsAllowed(challenge.hostname, "other.example.com, SERVICE.EXAMPLE.COM "), true);
});
test("TXT fragments must belong to a single exact record", () => {
  const value = controlTxtValue(challenge.nonce);
  assert.equal(matchesControlTxt([[value.slice(0, 20), value.slice(20)]], challenge.nonce), true);
  assert.equal(matchesControlTxt([[value.slice(0, 20)], [value.slice(20)]], challenge.nonce), false);
  assert.equal(matchesControlTxt([[`prefix${value}`], [`${value} `]], challenge.nonce), false);
});
test("observations expire and revoked or changed scope cannot remain current", () => {
  assert.equal(controlState(challenge, scope, issuedAt), "PENDING");
  const observed = { ...challenge, observedAt: issuedAt };
  assert.equal(controlState(observed, scope, issuedAt), "DNS_CONTROL_OBSERVED");
  for (const change of [{ workspaceId: "ws2" }, { targetId: "target2" }, { url: "https://service.example.com/other" }, { environment: "production" }]) assert.equal(controlState(observed, { ...scope, ...change }, issuedAt), "STALE_SCOPE");
  assert.equal(controlState(observed, scope, challenge.expiresAt), "EXPIRED");
  assert.equal(controlState({ ...observed, revokedAt: issuedAt }, scope, issuedAt), "REVOKED");
});
test("public view never grants execution, including matched TXT observation", () => {
  const view = controlView({ ...challenge, observedAt: issuedAt }, scope, challenge.hostname, issuedAt);
  assert.equal(view.executionAuthorization, "NOT_GRANTED");
  assert.equal(view.recordName, "_veydris-control.service.example.com.");
  assert.equal(view.status, "DNS_CONTROL_OBSERVED");
  assert.equal(view.verificationAvailable, true);
});
test("route is scoped and only enables explicit bounded TXT observation", () => {
  const route = source("src/app/api/targets/control/route.ts");
  assert.match(route, /enforceRbac\(req, \["ADMIN"\]\)/);
  assert.match(route, /source === "internal_session"/);
  assert.match(route, /req\.headers\.get\("origin"\) !== new URL\(req\.url\)\.origin/);
  assert.match(route, /readControlScope\(id, auth\.workspaceId\)/);
  assert.match(route, /current\.userId !== ctx\.auth\.userId/);
  const dns = source("src/lib/security/controlDns.ts");
  assert.match(dns, /resolver\.resolveTxt/);
  assert.match(dns, /resolver\.cancel\(\), 5000/);
  assert.doesNotMatch(dns, /setServers|fetch\(|resolve4|resolve6/);
  assert.match(source("src/lib/scanner/scanAdmissionPolicy.ts"), /LIVE_SCAN_PAUSED/);
  assert.match(source("scripts/verification-environment.mjs"), /VEYDRIS_OWNERSHIP_DNS_HOSTS: ""/);
  assert.match(source("src/app/api/docs/route.ts"), /"\/api\/targets\/control"/);
});
test("schema and conditional persistence include scope, expiry and nonce", () => {
  for (const file of ["prisma/schema.prisma", "prisma/schema.sql", "src/lib/db/tursoSchemaDdl.ts"]) assert.match(source(file), /TargetControlChallenge/);
  const repo = source("src/lib/repositories/targetControlRepository.ts");
  assert.match(repo, /randomBytes\(32\)/);
  assert.match(repo, /nonce: challenge\.nonce, revokedAt: null, observedAt: null, expiresAt: \{ gt: now \}/);
  assert.match(repo, /tx\.auditLog\.create/);
});
