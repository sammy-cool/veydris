import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { POST } from "@/app/api/review/github-commit/route";
import { validateRequestAuth, type AuthValidationResult } from "@/lib/auth/apiKeyValidator";
import { targetExistsById } from "@/lib/repositories/targetRepository";
import { checkPersistentRateLimit } from "@/lib/security/rateLimiter";

vi.mock("@/lib/auth/apiKeyValidator", () => ({ validateRequestAuth: vi.fn() }));
vi.mock("@/lib/repositories/targetRepository", () => ({ targetExistsById: vi.fn() }));
vi.mock("@/lib/security/rateLimiter", () => ({ checkPersistentRateLimit: vi.fn() }));

const origin = "https://veydris.example.test";
const sha = "a".repeat(40);
const repository = "example/repo";
const commitUrl = `https://github.com/${repository}/commit/${sha}`;
const auth = {
  source: "internal_session", userRole: "AUDITOR", authenticated: true, userId: "reviewer", workspaceId: "workspace-a",
} satisfies AuthValidationResult;
const upstream = vi.fn<typeof fetch>();

function call(data: object = { targetId: "project", commitUrl }, from = origin) {
  return POST(new Request(origin + "/api/review/github-commit", {
    method: "POST", headers: { "Content-Type": "application/json", Origin: from }, body: JSON.stringify(data),
  }));
}

beforeEach(() => {
  vi.resetAllMocks();
  vi.stubGlobal("fetch", upstream);
  vi.stubEnv("VEYDRIS_GITHUB_EVIDENCE_SCOPES", `workspace-a:${repository}`);
  vi.mocked(validateRequestAuth).mockResolvedValue(auth);
  vi.mocked(targetExistsById).mockResolvedValue(true);
  vi.mocked(checkPersistentRateLimit).mockResolvedValue({ allowed: true, remaining: 4, resetSeconds: 60 });
});
afterEach(() => { vi.unstubAllEnvs(); vi.unstubAllGlobals(); });

it("checks the exact scoped public commit without storing or returning provider details", async () => {
  upstream.mockResolvedValueOnce(Response.json({ sha, html_url: commitUrl, author: { email: "private@example.test" }, message: "private data" }));
  upstream.mockResolvedValueOnce(Response.json({ total_count: 2, check_runs: [
    { id: 1, head_sha: sha, status: "completed", conclusion: "failure", name: "Build", output: { text: "private" } },
    { id: 2, head_sha: sha, status: "queued", conclusion: null, name: "Mobile" },
  ] }));
  const response = await call();
  expect(response.status).toBe(200);
  expect(response.headers.get("Cache-Control")).toBe("private, no-store");
  expect(await response.json()).toEqual({
    basis: "PUBLIC_GITHUB_COMMIT", repository, sha, checkedAt: expect.any(String),
    checks: { state: "available", total: 2, runs: [
      { id: 1, status: "completed", conclusion: "failure", name: "Build" },
      { id: 2, status: "queued", conclusion: null, name: "Mobile" },
    ] },
  });
  expect(targetExistsById).toHaveBeenCalledWith("project", "workspace-a");
  expect(upstream).toHaveBeenNthCalledWith(1,
    `https://api.github.com/repos/${repository}/git/commits/${sha}`,
    expect.objectContaining({ redirect: "error", credentials: "omit", cache: "no-store" }),
  );
  expect(upstream).toHaveBeenNthCalledWith(2,
    `https://api.github.com/repos/${repository}/commits/${sha}/check-runs?filter=latest&per_page=10`,
    expect.objectContaining({ redirect: "error", credentials: "omit" }),
  );
  expect(upstream).toHaveBeenCalledTimes(2);
});

it("blocks machine credentials, foreign origins and unapproved repositories before any lookup", async () => {
  vi.mocked(validateRequestAuth).mockResolvedValueOnce({ ...auth, source: "api_key" });
  expect((await call()).status).toBe(403);
  expect((await call(undefined, "https://other.example")).status).toBe(403);
  vi.stubEnv("VEYDRIS_GITHUB_EVIDENCE_SCOPES", `other-workspace:${repository}`);
  expect((await call()).status).toBe(403);
  expect(upstream).not.toHaveBeenCalled();
});

it("fails closed on malformed, missing target and exhausted quota cases", async () => {
  expect((await call({ targetId: "project", commitUrl: commitUrl + "?token=fixture" })).status).toBe(400);
  vi.mocked(targetExistsById).mockResolvedValueOnce(false);
  expect((await call()).status).toBe(404);
  vi.mocked(checkPersistentRateLimit).mockResolvedValueOnce({ allowed: false, remaining: 0, resetSeconds: 20 });
  const limited = await call();
  expect(limited.status).toBe(429);
  expect(limited.headers.get("Retry-After")).toBe("20");
  expect(upstream).not.toHaveBeenCalled();
});

it.each([
  [404, {}, 404],
  [429, {}, 429],
  [200, { sha, html_url: "https://github.com/other/repo/commit/" + sha }, 502],
  [200, { sha: "b".repeat(40), html_url: commitUrl }, 502],
] as const)("maps GitHub status %s and invalid evidence without exposing the response body", async (status, body, expected) => {
  upstream.mockResolvedValueOnce(Response.json({ ...body, error: "upstream private data" }, { status }));
  const response = await call();
  expect(response.status).toBe(expected);
  expect(await response.text()).not.toContain("upstream private data");
});

it.each([
  [200, { total_count: 0, check_runs: [] }, { state: "available", total: 0, runs: [] }],
  [200, { total_count: 1, check_runs: [{ id: 3, head_sha: "b".repeat(40), name: "Other commit", status: "completed", conclusion: "success" }] }, { state: "unavailable" }],
  [403, { error: "Quota details" }, { state: "unavailable" }],
] as const)("retains commit evidence when GitHub checks return %s, preserving empty and unavailable states", async (status, data, checks) => {
  upstream.mockResolvedValueOnce(Response.json({ sha, html_url: commitUrl }));
  upstream.mockResolvedValueOnce(Response.json(data, { status }));
  const response = await call();
  expect(response.status).toBe(200);
  expect(await response.json()).toMatchObject({ basis: "PUBLIC_GITHUB_COMMIT", sha, checks });
});

it("denies an anonymous request and a malformed JSON body before provider access", async () => {
  vi.mocked(validateRequestAuth).mockResolvedValueOnce({
    authenticated: false, source: "unauthenticated", workspaceId: "workspace-a",
  });
  expect((await call()).status).toBe(401);
  const broken = await POST(new Request(origin + "/api/review/github-commit", {
    method: "POST", headers: { "Content-Type": "application/json", Origin: origin }, body: "{",
  }));
  expect(broken.status).toBe(400);
  expect((await call({ targetId: "project" })).status).toBe(400);
  expect(upstream).not.toHaveBeenCalled();
});

it("fails closed if the shared rate limiter cannot be reached", async () => {
  vi.mocked(checkPersistentRateLimit).mockRejectedValueOnce(new Error("private storage error"));
  const response = await call();
  expect(response.status).toBe(503);
  expect(await response.text()).not.toContain("private storage error");
  expect(upstream).not.toHaveBeenCalled();
});
