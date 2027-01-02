import { createHash, randomUUID } from "node:crypto";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { GET, POST } from "@/app/api/page-checks/route";
import { AUTH_CONSTANTS } from "@/constants";
import { createSignedSessionToken } from "@/lib/auth/sessionToken";
import { prisma } from "@/lib/db/prisma";

const origin = "https://veydris.example.test";
const endpoint = origin + "/api/page-checks";
const site = "https://service.example.com";
const evidence = {
  format: "veydris-page-1", path: "/docs", observedAt: "2026-01-01T00:00:00.000Z", revision: null,
  status: 200, kind: "html", bytes: 125,
  checks: { title: false, language: true, viewport: true, headingCount: 1, canonical: false, robotsNoindex: false,
    cacheControl: false, contentSecurityPolicy: false, contentSecurityPolicyReportOnly: false, frameOptions: false },
};
let workspaceId: string;
let otherWorkspace: string;
let operatorCookie: string;
let operatorId: string;

async function session(role: "ADMIN" | "OPERATOR" | "AUDITOR", workspace = workspaceId) {
  const user = await prisma.user.create({
    data: { workspaceId: workspace, email: `${randomUUID()}@example.test`, name: "Fixture", role, passwordHash: "unused" },
  });
  const token = await createSignedSessionToken({
    uid: user.id, wid: workspace, email: user.email, role, tv: user.tokenVersion,
  });
  return { user, cookie: `${AUTH_CONSTANTS.SESSION_COOKIE_NAME}=${token}` };
}

function post({
  key = randomUUID(), url = site + evidence.path, report = evidence,
  headers = {}, requestUrl = endpoint, rawBody = JSON.stringify({ url, evidence: report }),
}: {
  key?: string; url?: string; report?: unknown; headers?: HeadersInit; requestUrl?: string; rawBody?: string;
} = {}) {
  const requestHeaders = new Headers({ Cookie: operatorCookie, Origin: origin, "Idempotency-Key": key, "Content-Type": "application/json" });
  new Headers(headers).forEach((value, name) => requestHeaders.set(name, value));
  return POST(new Request(requestUrl, { method: "POST", body: rawBody, headers: requestHeaders }));
}

function get(query = "", cookie = operatorCookie) {
  return GET(new Request(endpoint + query, { headers: { Cookie: cookie } }));
}

function expectPrivate(response: Response, status: number) {
  expect(response.status).toBe(status);
  expect(response.headers.get("Cache-Control")).toBe("private, no-store");
}

beforeEach(async () => {
  workspaceId = randomUUID();
  otherWorkspace = randomUUID();
  const operator = await session("OPERATOR");
  operatorCookie = operator.cookie;
  operatorId = operator.user.id;
});

afterEach(async () => {
  vi.restoreAllMocks();
  const scope = { workspaceId: { in: [workspaceId, otherWorkspace] } };
  await prisma.pageEvidenceRun.deleteMany({ where: scope });
  await prisma.target.deleteMany({ where: scope });
  await prisma.user.deleteMany({ where: scope });
  await prisma.apiKey.deleteMany({ where: scope });
  await prisma.rateLimitRecord.deleteMany({ where: { key: { in: [workspaceId, otherWorkspace].map(id => `page-evidence:${id}`) } } });
});

it("persists one run on concurrent replay and leaves a conflicting import unwritten", async () => {
  const key = randomUUID();
  const responses = await Promise.all([post({ key }), post({ key }), post({ key })]);
  expect(responses.map(response => response.status).sort()).toEqual([200, 200, 201]);
  const results = await Promise.all(responses.map(response => response.json()));
  expect(new Set(results.map(result => result.id)).size).toBe(1);

  expectPrivate(await post({ key, url: "https://elsewhere.example.com/docs" }), 409);
  expect(await prisma.pageEvidenceRun.count({ where: { workspaceId } })).toBe(1);
  expect(await prisma.target.findMany({ where: { workspaceId }, select: { url: true, sslStatus: true } }))
    .toEqual([{ url: site, sslStatus: "Unassessed" }]);
  const response = await get(`?run=${results[0].id}`);
  expectPrivate(response, 200);
  expect(await response.json()).toMatchObject({ selected: { origin: site, evidence }, earlier: null });
});

it.each([1, 2])("retries SQLite contention in transaction %i through the normal import path", async (blocked) => {
  const original = prisma.$transaction.bind(prisma);
  let attempts = 0;
  vi.spyOn(prisma, "$transaction").mockImplementation(((...args: Parameters<typeof original>) => {
    attempts++;
    // The rate limiter is the first transaction and the evidence write is second.
    if (attempts === blocked) return Promise.reject(Object.assign(new Error("Fixture database busy"), { code: "P1008" }));
    return original(...args);
  }) as typeof original);
  expectPrivate(await post(), 201);
  expect(attempts).toBe(3);
  expect(await prisma.pageEvidenceRun.count({ where: { workspaceId } })).toBe(1);
});

it("keeps the selected comparison scoped to the same workspace, target, path and environment", async () => {
  const target = await prisma.target.create({ data: { workspaceId, name: "Fixture", url: site + "/", environment: "staging" } });
  const { id: earlierId } = await (await post()).json();
  await prisma.pageEvidenceRun.update({ where: { id: earlierId }, data: { createdAt: new Date("2026-01-01") } });
  const otherPath = await post({ url: site + "/about", report: { ...evidence, path: "/about" } });
  expectPrivate(otherPath, 201);
  await prisma.target.update({ where: { id: target.id }, data: { environment: "production" } });
  expectPrivate(await post(), 201);
  await prisma.target.update({ where: { id: target.id }, data: { environment: "staging" } });
  const latest = { ...evidence, observedAt: "2026-01-02T00:00:00.000Z", checks: { ...evidence.checks, title: true } };
  const { id } = await (await post({ report: latest })).json();
  const auditor = await session("AUDITOR");
  const result = await get(`?run=${id}`, auditor.cookie);
  expectPrivate(result, 200);
  expect(await result.json()).toMatchObject({
    selected: { id, targetId: target.id, evidence: latest, environment: "staging" },
    earlier: { id: earlierId, evidence },
  });
  expect(await prisma.target.count({ where: { workspaceId } })).toBe(1);
  const foreign = (await session("ADMIN", otherWorkspace)).cookie;
  expectPrivate(await get(`?run=${id}`, foreign), 404);
  expect(await (await get("", foreign)).json()).toEqual({ recent: [], selected: null, earlier: null });
  expectPrivate(await get(`?run=${id}&run=${earlierId}`), 400);

  // A legacy or damaged row with a mismatched workspace must stay private
  // even when its own workspaceId matches the reader.
  await prisma.pageEvidenceRun.update({ where: { id }, data: { workspaceId: otherWorkspace } });
  expectPrivate(await get(`?run=${id}`, foreign), 404);
  expect(await (await get("", foreign)).json()).toEqual({ recent: [], selected: null, earlier: null });
});

it("applies browser origin and live role rules to writes and prevents caching denials", async () => {
  const auditor = await session("AUDITOR");
  expectPrivate(await post({ headers: { Cookie: auditor.cookie } }), 403);
  expectPrivate(await get("", ""), 401);
  expectPrivate(await post({ headers: { Origin: "https://elsewhere.example.test" } }), 403);
  expectPrivate(await post({ headers: { "Sec-Fetch-Site": "same-site" } }), 403);
  const requestUrl = "http://internal.example.test/api/page-checks";
  const forwarded = { Host: "veydris.example.test", "X-Forwarded-Proto": "https" };
  expectPrivate(await post({ requestUrl, headers: { ...forwarded, Origin: "http://veydris.example.test" } }), 403);
  const token = randomUUID();
  await prisma.apiKey.create({ data: {
    name: "Fixture key", prefix: "fixture", workspaceId, role: "OPERATOR",
    keyHash: createHash("sha256").update(token).digest("hex"),
  } });
  expectPrivate(await post({ headers: { Authorization: `Bearer ${token}` } }), 403);
  expect(await prisma.target.count({ where: { workspaceId } })).toBe(0);
  expectPrivate(await post({ requestUrl, headers: forwarded }), 201);
});

it("returns a private rate-limit response with retry guidance and no evidence write", async () => {
  await prisma.rateLimitRecord.create({ data: {
    key: `page-evidence:${workspaceId}`, count: 30, resetAt: new Date(Date.now() + 60_000),
  } });
  const response = await post();
  expectPrivate(response, 429);
  expect(Number(response.headers.get("Retry-After"))).toBeGreaterThan(0);
  expect(await prisma.target.count({ where: { workspaceId } })).toBe(0);
});

it("returns an exact replay of a legacy observation without allowing a new import of it", async () => {
  const requestKey = randomUUID();
  const report = { ...evidence, bytes: 0 };
  const raw = JSON.stringify(report);
  const target = await prisma.target.create({ data: { workspaceId, name: "Fixture", url: site } });
  const saved = await prisma.pageEvidenceRun.create({ data: {
    workspaceId, actorId: operatorId, requestKey, targetId: target.id, origin: site,
    path: report.path, environment: target.environment, evidence: raw,
    fingerprint: createHash("sha256").update(JSON.stringify([site, raw])).digest("hex"),
  } });
  expectPrivate(await post({ report }), 400);
  const replay = await post({ key: requestKey, report });
  expectPrivate(replay, 200);
  expect(await replay.json()).toEqual({ id: saved.id });
  expect(await prisma.pageEvidenceRun.count({ where: { workspaceId } })).toBe(1);
});

it("validates the URL identity, bounded JSON and response evidence before creating a target", async () => {
  for (const url of [site + "/other", site + "/docs?mode=private", site + "/docs#", "https://@service.example.com/docs",
    "https:///service.example.com/docs", "https://service.example.com./docs", "https://service.example.com:444/docs"]) {
    expectPrivate(await post({ url }), 400);
  }
  expectPrivate(await post({ key: "invalid" }), 400);
  expectPrivate(await post({ rawBody: " ".repeat(16_385) }), 413);
  expectPrivate(await post({ report: { ...evidence, bytes: 0 } }), 400);
  expectPrivate(await post({ report: { ...evidence, kind: "partial", status: null, checks: Object.fromEntries(
    Object.keys(evidence.checks).map(key => [key, null]),
  ) } }), 400);
  expect(await prisma.target.count({ where: { workspaceId } })).toBe(0);
  const checks = Object.fromEntries(Object.keys(evidence.checks).map(key => [key, null]));
  const unavailable = { ...evidence, kind: "unavailable", status: null, bytes: null, checks };
  expectPrivate(await post({ report: { ...unavailable, checks: { ...checks, frameOptions: false } } }), 400);
  expectPrivate(await post({ report: unavailable }), 201);
});
