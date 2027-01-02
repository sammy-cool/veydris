import { test } from "node:test";
import assert from "node:assert/strict";
import { smokeLive } from "./smoke-live.mjs";
import { SITE_CHECK_PATH } from "../src/config/site-check.mjs";

const origin = "https://example.com";
const pages = ["/", "/review", "/docs", "/docs/self-hosting", "/docs/performance-evidence", "/docs/security-scanning"];
const sitemap = (paths = pages) => `<urlset>${paths.map((path) => `<url><loc>${new URL(path, origin).href}</loc></url>`).join("")}</urlset>`;
const html = (title) => new Response(`<html><body><h1>${title}</h1></body></html>`, { headers: { "content-type": "text/html; charset=utf-8" } });
function healthyResponse(url) {
  switch (url.pathname) {
    case "/": return html(`Veydris <a href="${SITE_CHECK_PATH}">Check your own deployed site</a>`);
    case SITE_CHECK_PATH: return new Response("<h1>Check your deployed site</h1>", { headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Content-Security-Policy": "default-src 'self'; connect-src 'self' https:; upgrade-insecure-requests",
      "Referrer-Policy": "no-referrer",
    } });
    case "/review": return html("What do you need to check?");
    case "/docs": return html("Veydris documentation");
    case "/docs/self-hosting": return html("Self-host Veydris");
    case "/docs/performance-evidence": return html("Launch readiness and performance evidence");
    case "/docs/security-scanning": return html("Security scanning with Veydris");
    case "/api/health": return Response.json({ status: "healthy", database: { status: "connected" } });
    case "/robots.txt": return new Response(`Disallow: /dashboard\nSitemap: ${origin}/sitemap.xml`);
    case "/sitemap.xml": return new Response(sitemap());
    case "/manifest.webmanifest": return Response.json({ name: "Veydris", start_url: "/", icons: [{ src: "/icon.svg" }] });
    case "/dashboard": return new Response(null, { status: 307, headers: { location: "/login?from=%2Fdashboard" } });
    default: throw new Error("Unexpected route");
  }
}

test("all deployment smoke contracts pass", async () => {
  const results = await smokeLive(origin, async (url, options) => {
    assert.equal(options.redirect, "manual");
    if (url.pathname === "/api/health") assert.equal(url.search, "?strict=true");
    return healthyResponse(url);
  });
  assert.equal(results.length, 12);
  assert.ok(results.every((result) => result.passed));
});

test("reports a missing homepage entry or browser policy for the deployed-site workflow", async () => {
  const results = await smokeLive(origin, async url => {
    if (url.pathname === "/") return html("Veydris");
    if (url.pathname === SITE_CHECK_PATH) return html("Check your deployed site");
    return healthyResponse(url);
  });
  assert.deepEqual(results.filter(result => !result.passed).map(result => result.path), ["/", SITE_CHECK_PATH]);
});

test("rejects a missing manifest or a JSON document without the expected identity", async () => {
  for (const invalid of [new Response(null, { status: 404 }), Response.json({ name: "Veydris", start_url: "/", icons: [] })]) {
    const results = await smokeLive(origin, async url => url.pathname === "/manifest.webmanifest" ? invalid : healthyResponse(url));
    assert.deepEqual(results.filter(result => !result.passed).map(result => result.path), ["/manifest.webmanifest"]);
  }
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


test("rejects missing documentation, wrong response type and stale crawler metadata", async () => {
  const results = await smokeLive(origin, async (url) => {
    switch (url.pathname) {
      case "/review":
      case "/docs": return new Response("Not found", { status: 404 });
      case "/docs/self-hosting": return html("Veydris homepage instead of guide");
      case "/docs/performance-evidence": return html("Old index");
      case "/docs/security-scanning": return Response.json({ title: "Security scanning with Veydris" });
      case "/robots.txt": return new Response(`Disallow: /dashboard\nDisallow: /docs/\nSitemap: ${origin}/sitemap.xml`);
      case "/sitemap.xml": return new Response(sitemap(["/"]));
      default: return healthyResponse(url);
    }
  });
  assert.deepEqual(results.filter((r) => !r.passed).map((r) => r.path), ["/review", "/docs", "/docs/self-hosting", "/docs/performance-evidence", "/docs/security-scanning", "/robots.txt", "/sitemap.xml"]);
});

test("rejects foreign, duplicate or private sitemap entries and incomplete login redirect", async () => {
  for (const paths of [[...pages.slice(0, -1), "https://other.example/docs/security-scanning"], [...pages, "/dashboard"], [...pages.slice(0, -1), "/docs"]]) {
    const results = await smokeLive(origin, async (url) => {
      if (url.pathname === "/sitemap.xml") return new Response(sitemap(paths));
      if (url.pathname === "/dashboard") return new Response(null, { status: 307, headers: { location: "/login" } });
      return healthyResponse(url);
    });
    assert.deepEqual(results.filter((r) => !r.passed).map((r) => r.path), ["/sitemap.xml", "/dashboard"]);
  }
});

test("requires the expected build revision even on a healthy deployment", async () => {
  const expected = "a".repeat(40);
  const other = "b".repeat(40);
  for (const revision of [expected, other, undefined, "main"]) {
    const results = await smokeLive(origin, async url => {
      if (url.pathname !== "/api/health") {
        const response = healthyResponse(url);
        response.headers.set("X-Veydris-Build-Revision", expected);
        return response;
      }
      return Response.json({ status: "healthy", database: { status: "connected" }, buildRevision: revision });
    }, { expectedRevision: expected.toUpperCase() });
    const health = results.find(item => item.path === "/api/health?strict=true");
    assert.equal(health.passed, revision === expected);
    assert.equal(health.expectedRevision, expected);
    assert.equal(health.observedRevision, revision === expected || revision === other ? revision : null);
    assert.ok(results.filter(item => item !== health).every(item => item.passed));
  }
});

test("rejects malformed expected revision before issuing requests", async () => {
  await assert.rejects(
    smokeLive(origin, () => assert.fail("unexpected request"), { expectedRevision: "main" }),
    /full 40-character Git commit SHA/,
  );
});

test("rejects a mixed rollout even when strict health identifies the expected build", async () => {
  const expected = "a".repeat(40);
  const other = "b".repeat(40);
  const results = await smokeLive(origin, async url => {
    if (url.pathname === "/api/health") {
      return Response.json({ status: "healthy", database: { status: "connected" }, buildRevision: expected });
    }
    const response = healthyResponse(url);
    if (url.pathname !== "/robots.txt") {
      response.headers.set("X-Veydris-Build-Revision", url.pathname === "/docs" ? other : expected);
    }
    return response;
  }, { expectedRevision: expected });
  const failures = results.filter(row => !row.passed);
  assert.deepEqual(failures.map(({ path, observedRevision }) => [path, observedRevision]), [["/docs", other], ["/robots.txt", null]]);
});
