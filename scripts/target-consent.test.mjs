import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { parseConsentInput, consentState, mayReviewConsent, consentView } from "../src/lib/domain/targetConsentPolicy.ts";
import { controlState, CONTROL_TTL_MS } from "../src/lib/domain/targetControlPolicy.ts";
import { readConsentBody } from "../src/lib/api/consentBody.ts";

const now = new Date("2026-12-19T12:00:00Z");
const scope = { targetId: "target1", workspaceId: "ws1", url: "https://service.example.com/path", environment: "staging" };
const version = "f7c53da9-6602-4bbb-aab1-634a9fb733fd";
const expectedScope = { expectedUrl: scope.url, expectedEnvironment: scope.environment };
const input = { ...expectedScope, action: "submit", expectedVersion: null, confirmed: true, ownerReference: " Platform-Team ", approvalReference: "SEC-123", expiresOnUtc: "2027-01-01" };
const record = { ...scope, version, ownerReference: "Platform-Team", approvalReference: "SEC-123", submittedBy: "admin1", submittedAt: now, expiresAt: new Date("2027-01-01T00:00:00Z"), reviewedBy: null, reviewedAt: null, revokedAt: null };
const source = (name) => readFileSync(new URL(`../${name}`, import.meta.url), "utf8");
const request = (body, headers = { "content-type": "application/json" }, signal) => new Request("http://localhost/consent", { method: "POST", body, headers, signal, duplex: "half" });

test("submit validates bounded references, explicit confirmation and UTC expiry", () => {
  const parsed = parseConsentInput(input, now);
  assert.equal(parsed.ownerReference, "Platform-Team");
  assert.equal(parsed.expiresAt.toISOString(), "2027-01-01T00:00:00.000Z");
  for (const invalid of [{ confirmed: false }, { ownerReference: "" }, { approvalReference: "https://example.com/token" }, { ownerReference: "x".repeat(121) }, { expiresOnUtc: "2027-02-01" }, { expiresOnUtc: "2026-12-19" }, { expiresOnUtc: "2027-02-30" }, { expectedVersion: "-".repeat(36) }, { expectedVersion: undefined }, { expectedUrl: undefined }, { expectedEnvironment: "" }]) assert.throws(() => parseConsentInput({ ...input, ...invalid }, now));
});
test("review and revocation require the exact version and review acknowledgement", () => {
  assert.deepEqual(parseConsentInput({ ...expectedScope, action: "review", expectedVersion: version, confirmed: true }, now), { ...expectedScope, action: "review", expectedVersion: version });
  assert.deepEqual(parseConsentInput({ ...expectedScope, action: "revoke", expectedVersion: version }, now), { ...expectedScope, action: "revoke", expectedVersion: version });
  for (const invalid of [null, [], { action: "execute" }, { action: "review", expectedVersion: version }, { action: "review", expectedVersion: null, confirmed: true }, { action: "revoke", expectedVersion: "stale" }]) assert.throws(() => parseConsentInput(invalid && !Array.isArray(invalid) && typeof invalid === "object" ? { ...expectedScope, ...invalid } : invalid, now));
});
test("independent review prohibits self-review and repeated review", () => {
  assert.equal(consentState(record, scope, now), "PENDING_REVIEW");
  assert.equal(mayReviewConsent(record, scope, "admin1", now), false);
  assert.equal(mayReviewConsent(record, scope, "admin2", now), true);
  const reviewed = { ...record, reviewedBy: "admin2", reviewedAt: now };
  assert.equal(consentState(reviewed, scope, now), "REFERENCES_REVIEWED");
  assert.equal(mayReviewConsent(reviewed, scope, "admin3", now), false);
  assert.equal(consentState({ ...reviewed, reviewedBy: "admin1" }, scope, now), "INVALID_REVIEW");
  assert.equal(consentState({ ...reviewed, reviewedAt: null }, scope, now), "INVALID_REVIEW");
});
test("expired, revoked and changed scope cannot remain reviewable", () => {
  for (const change of [{ targetId: "t2" }, { workspaceId: "ws2" }, { url: "https://service.example.com/other" }, { environment: "production" }]) assert.equal(consentState(record, { ...scope, ...change }, now), "STALE_SCOPE");
  assert.equal(consentState(record, scope, record.expiresAt), "EXPIRED");
  assert.equal(consentState({ ...record, revokedAt: now }, scope, now), "REVOKED");
  assert.equal(consentState({ ...record, expiresAt: new Date(NaN) }, scope, now), "EXPIRED");
  assert.equal(consentState({ ...record, reviewedBy: "admin2", reviewedAt: new Date(+now + 1) }, scope, now), "INVALID_REVIEW");
});
test("reviewed references and DNS observations never authorize execution", () => {
  for (const data of [null, record, { ...record, reviewedBy: "admin2", reviewedAt: now }, { ...record, revokedAt: now }]) {
    const view = consentView(data, scope, "admin2", now);
    assert.equal(view.executionAuthorization, "NOT_GRANTED");
    assert.equal(Object.hasOwn(view, "submittedBy"), false);
    assert.equal(Object.hasOwn(view, "reviewedBy"), false);
  }
  const challenge = { ...scope, hostname: "service.example.com", nonce: "a".repeat(64), issuedAt: now, expiresAt: new Date(+now + CONTROL_TTL_MS), observedAt: new Date(+now - 1), revokedAt: null };
  assert.equal(controlState(challenge, scope, now), "INVALID_OBSERVATION");
  assert.equal(controlState({ ...challenge, observedAt: new Date(+now + 1) }, scope, now), "INVALID_OBSERVATION");
  assert.equal(controlState({ ...challenge, expiresAt: new Date(+now + CONTROL_TTL_MS + 1) }, scope, now), "EXPIRED");
});
test("bounded JSON rejects wrong content type, malformed UTF-8, and oversized bodies", async () => {
  assert.deepEqual(await readConsentBody(request(JSON.stringify(input))), input);
  await assert.rejects(readConsentBody(request("{}", { "content-type": "text/plain" })), { status: 415 });
  await assert.rejects(readConsentBody(request("{")), { status: 400 });
  await assert.rejects(readConsentBody(request(new Uint8Array([0xff]))), { status: 400 });
  await assert.rejects(readConsentBody(request("{}", { "content-type": "application/json", "content-length": "4097" })), { status: 413 });
  await assert.rejects(readConsentBody(request(new Uint8Array(4097))), { status: 413 });
});
test("stalled and aborted bodies release locks", async () => {
  let cancelled = false;
  const stream = new ReadableStream({ cancel() { cancelled = true; return new Promise(() => {}); } });
  const timer = setTimeout(() => {}, 1000);
  try {
    await assert.rejects(readConsentBody(request(stream), 4096, 20), { status: 408 });
    assert.equal(cancelled, true);
    assert.equal(stream.locked, false);
  } finally { clearTimeout(timer); }
  const controller = new AbortController();
  const pendingStream = new ReadableStream();
  const pending = readConsentBody(request(pendingStream, undefined, controller.signal));
  controller.abort();
  await assert.rejects(pending, { status: 408 });
  assert.equal(pendingStream.locked, false);
});
test("route scope, stale-write and non-execution wiring is retained", () => {
  const route = source("src/app/api/targets/consent/route.ts");
  assert.match(route, /enforceRbac\(req, \["ADMIN"\]\)/);
  assert.match(route, /auth.source !== "internal_session"/);
  assert.match(route, /req\.headers\.get\("origin"\) !== new URL\(req.url\).origin/);
  assert.match(route, /readControlScope\(id, auth.workspaceId\)/);
  assert.match(route, /current.actor.id !== ctx.actor.id/);
  assert.match(route, /input.expectedUrl !== ctx.scope.url/);
  assert.match(route, /if \(input.action !== "revoke"\)/);
  assert.match(route, /failClosed: true/);
  assert.match(source("src/app/api/targets/control/route.ts"), /failClosed: true/);
  assert.match(source("src/lib/security/rateLimiter.ts"), /if \(options.failClosed\) throw/);
  assert.doesNotMatch(route, /fetch\(|observeDnsControl|executeScan/);
  const repo = source("src/lib/repositories/targetConsentRepository.ts");
  assert.match(repo, /existing\?\.version \?\? null\) !== input.expectedVersion/);
  assert.match(repo, /tx\.auditLog\.create/);
  assert.match(repo, /tx\.targetConsentRecord\.updateMany/);
  assert.match(source("src/lib/scanner/scanAdmissionPolicy.ts"), /LIVE_SCAN_PAUSED/);
  assert.equal(JSON.parse(source("package.json")).scripts["verify:release"], "npm run verify:all && npm run test:coverage:release");
});
test("both schema provisioning paths include the same new consent table", () => {
  const sql = source("prisma/schema.sql");
  const ddl = source("src/lib/db/tursoSchemaDdl.ts");
  for (const text of [sql, ddl, source("prisma/schema.prisma")]) assert.match(text, /TargetConsentRecord/);
  const table = sql.match(/CREATE TABLE IF NOT EXISTS "TargetConsentRecord" \([\s\S]*?\n\);/)[0].slice(0, -1);
  assert.ok(ddl.includes(JSON.stringify(table)));
});
