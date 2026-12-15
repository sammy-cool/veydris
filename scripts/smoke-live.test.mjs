import { test } from "node:test";
import assert from "node:assert/strict";
import { smokeLive } from "./smoke-live.mjs";

const origin = "https://example.com";
function healthyResponse(url) {
  switch (url.pathname) {
    case "/": return new Response("Veydris");
    case "/api/health": return Response.json({ status: "healthy", database: { status: "connected" } });
    case "/robots.txt": return new Response("Disallow: /dashboard");
    case "/sitemap.xml": return new Response("<urlset></urlset>");
    case "/dashboard": return new Response(null, { status: 307, headers: { location: "/login?from=%2Fdashboard" } });
    default: throw new Error("Unexpected route");
  }
}

test("all five public smoke contracts pass", async () => {
  const results = await smokeLive(origin, async (url, options) => {
    assert.equal(options.redirect, "manual");
    if (url.pathname === "/api/health") assert.equal(url.search, "?strict=true");
    return healthyResponse(url);
  });
  assert.equal(results.length, 5);
  assert.ok(results.every((result) => result.passed));
});

test("rejects degraded health, wrong redirect and transport failures", async () => {
  const results = await smokeLive(origin, async (url) => {
    if (url.pathname === "/api/health") return Response.json({ status: "degraded" });
    if (url.pathname === "/dashboard") return new Response(null, { status: 307, headers: { location: "https://other.example/login" } });
    if (url.pathname === "/robots.txt") throw new Error("network");
    return healthyResponse(url);
  });
  assert.deepEqual(results.filter((r) => !r.passed).map((r) => r.path), ["/api/health?strict=true", "/robots.txt", "/dashboard"]);
});

test("rejects invalid origins before issuing requests", async () => {
  for (const url of ["http://example.com", "https://user@example.com", "https://example.com/path"]) {
    await assert.rejects(smokeLive(url, () => assert.fail("unexpected request")));
  }
});
