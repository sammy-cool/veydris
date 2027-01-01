import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { once } from "node:events";
import { createServer } from "node:http";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { localRouteMarkdown, parseLocalRouteReport } from "../src/lib/website-check/localRouteReport.ts";

const exec = promisify(execFile);
const script = fileURLToPath(new URL("./check-public-routes.mjs", import.meta.url));
const run = (...args) => exec(process.execPath, [script, ...args], { timeout: 15_000 });

async function fixture(t, handler) {
  const server = createServer(handler).listen(0, "127.0.0.1");
  t.after(async () => {
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
  });
  await once(server, "listening");
  return String(server.address().port);
}

function sitemap(...urls) {
  const entries = urls.map(url => `<url><loc>${url}</loc></url>`).join("");
  return `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">${entries}</urlset>`;
}

test("accepts a local port and rejects remote URLs and extra arguments", async () => {
  for (const args of [[], ["https://unrelated.example"], ["80"], ["65536"], ["3000", "/admin"]]) {
    await assert.rejects(run(...args), { code: 2 });
  }
});

test("discovers public pages, deduplicates them and omits excluded entries from output", async t => {
  const observed = [];
  const port = await fixture(t, (req, res) => {
    observed.push([req.method, req.url, req.headers.cookie]);
    const origin = `http://${req.headers.host}`;
    if (req.url === "/sitemap.xml") return res.end(sitemap(
      origin + "/", origin + "/docs", origin.replace("127.0.0.1", "localhost") + "/docs",
      "https://outside.example/docs", origin + "/api/data", origin + "/login", origin + "/private?token=fixture",
    ));
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Set-Cookie": "example=fixture" });
    res.end();
  });
  const { stdout } = await run(port);
  assert.match(stdout, /HTML responses: 2\/2\. Sitemap entries excluded: 4/);
  assert.match(stdout, /\| `\/docs` \| 200 \| HTML response \|/);
  assert.doesNotMatch(stdout, /fixture|outside\.example|\/api\/data/);
  assert.deepEqual(observed, [["GET", "/sitemap.xml", undefined], ["HEAD", "/", undefined], ["HEAD", "/docs", undefined]]);
});

test("maps one canonical origin to loopback paths with either flag order", async t => {
  const canonical = "https://site.invalid:8443";
  const observed = [];
  const port = await fixture(t, (req, res) => {
    observed.push([req.method, req.url, req.headers.host]);
    if (req.url === "/sitemap.xml") return res.end(sitemap(
      canonical + "/", canonical + "/docs", `http://${req.headers.host}/docs`,
      // eslint-disable-next-line sonarjs/no-clear-text-protocols -- Excluded sitemap fixture.
      "https://site.invalid/docs", "http://site.invalid:8443/docs",
      "https://sub.site.invalid:8443/docs", "https://site.invalid.other.invalid:8443/docs",
      "https://user@site.invalid:8443/docs", canonical + "/docs?query=1", canonical + "/docs#section",
      canonical + "/DASHBOARD/settings", canonical + "/api/data", canonical + "/docs%2Fhidden",
      canonical + "/docs//hidden", canonical + "/" + "a".repeat(129),
    ));
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end();
  });
  const host = `127.0.0.1:${port}`;
  const checks = [["GET", "/sitemap.xml", host], ["HEAD", "/", host], ["HEAD", "/docs", host]];
  for (const flags of [
    ["--canonical-origin", canonical, "--json"],
    ["--json", "--canonical-origin", canonical + "/"],
  ]) {
    const { stdout } = await run(port, ...flags);
    const report = JSON.parse(stdout);
    assert.deepEqual(report.rows.map(row => row.path), ["/", "/docs"]);
    assert.equal(report.skipped, 12);
    assert.doesNotMatch(stdout, /site\.invalid/);
    assert.deepEqual(observed.splice(0), checks);
  }
  const { stdout } = await run(port, "--json");
  const report = JSON.parse(stdout);
  assert.deepEqual(report.rows.map(row => row.path), ["/docs"]);
  assert.equal(report.skipped, 14);
  assert.deepEqual(observed, [checks[0], checks[2]]);
});

test("rejects bad flags and non-normalized canonical origins before requesting the sitemap", async t => {
  let requests = 0;
  const port = await fixture(t, (_req, res) => {
    requests++;
    res.end();
  });
  const origin = "https://site.invalid";
  const invalidFlags = [
    ["--json", "--json"], ["--other"], ["--canonical-origin"], ["--canonical-origin", "--json"],
    ["--canonical-origin", origin, "--canonical-origin", origin],
    ...[
      // eslint-disable-next-line sonarjs/no-clear-text-protocols -- Rejected CLI input fixture.
      "http://site.invalid", "site.invalid", origin + "/docs", origin + "/.",
      origin + "?", origin + "#", "https://user:pass@site.invalid", "https://@site.invalid",
      origin + ":443", "https://SITE.invalid", origin + " ",
    ].map(value => ["--canonical-origin", value]),
  ];
  for (const flags of invalidFlags) {
    await assert.rejects(run(port, ...flags), error => {
      assert.equal(error.code, 2);
      assert.match(error.stderr, /\[--json\] \[--canonical-origin <URL>\]/);
      return true;
    });
  }
  assert.equal(requests, 0);
});

test("reports redirects without following them, and stops after rate limiting", async t => {
  const observed = [];
  const port = await fixture(t, (req, res) => {
    observed.push(req.url);
    const origin = `http://${req.headers.host}`;
    if (req.url === "/sitemap.xml") return res.end(sitemap(origin + "/moved", origin + "/busy", origin + "/later"));
    if (req.url === "/moved") res.writeHead(302, { Location: origin + "/instead" });
    if (req.url === "/busy") res.writeHead(429, { "Retry-After": "30" });
    res.end();
  });
  await assert.rejects(run(port), error => {
    assert.equal(error.code, 1);
    assert.match(error.stdout, /Start here.*moved.*Redirected/);
    assert.match(error.stdout, /Rate limited/);
    assert.match(error.stdout, /Eligible routes unchecked: 1/);
    return true;
  });
  assert.deepEqual(observed, ["/sitemap.xml", "/moved", "/busy"]);
});

test("bounds a report to twenty eligible routes, retaining the unchecked count", async t => {
  let requests = 0;
  const port = await fixture(t, (req, res) => {
    if (req.url === "/sitemap.xml") {
      return res.end(sitemap(...Array.from({ length: 21 }, (_, i) => `http://${req.headers.host}/page-${i}`)));
    }
    requests++;
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end();
  });
  await assert.rejects(run(port), error => {
    assert.equal(error.code, 1);
    assert.match(error.stdout, /HTML responses: 20\/20.*unchecked: 1/);
    return true;
  });
  assert.equal(requests, 20);
});

test("rejects invalid, oversized or unavailable sitemaps before any page requests", async t => {
  const observed = [];
  let body = "<!DOCTYPE urlset><urlset/>";
  let status = 200;
  const port = await fixture(t, (req, res) => {
    observed.push(req.url);
    res.writeHead(status);
    res.end(body);
  });
  await assert.rejects(run(port), { code: 2 });
  body = " ".repeat(65_537);
  await assert.rejects(run(port), { code: 2 });
  status = 503;
  await assert.rejects(run(port), { code: 2 });
  assert.deepEqual(observed, ["/sitemap.xml", "/sitemap.xml", "/sitemap.xml"]);
});

test("exports structured observations on a failed run without including host or response data", async t => {
  const port = await fixture(t, (req, res) => {
    if (req.url === "/sitemap.xml") {
      return res.end(sitemap(`http://${req.headers.host}/`, `http://${req.headers.host}/docs`));
    }
    res.writeHead(req.url === "/" ? 200 : 503, { "Content-Type": "text/html", "Set-Cookie": "fixture=private" });
    res.end();
  });
  await assert.rejects(run(port, "--json"), error => {
    assert.equal(error.code, 1);
    const report = JSON.parse(error.stdout);
    assert.equal(report.format, "veydris-local-routes-1");
    assert.equal(new Date(report.measuredAt).toISOString(), report.measuredAt);
    assert.deepEqual(report.rows, [
      { path: "/", status: 200, html: true },
      { path: "/docs", status: 503, html: false },
    ]);
    assert.equal(report.skipped, 0);
    assert.equal(report.remaining, 0);
    assert.doesNotMatch(error.stdout, /127\.0\.0\.1|private/);
    const parsed = parseLocalRouteReport(error.stdout);
    assert.match(localRouteMarkdown(parsed), /Start here.*docs/);
    return true;
  });
});
