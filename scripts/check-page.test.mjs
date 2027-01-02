import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { once } from "node:events";
import { createServer } from "node:http";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const exec = promisify(execFile);
const script = fileURLToPath(new URL("./check-page.mjs", import.meta.url));
const run = (...args) => exec(process.execPath, [script, ...args], { timeout: 9_000 });
const htmlHeaders = { "Content-Type": "text/html; charset=utf-8" };
const missingChecks = {
  title: null,
  language: null,
  viewport: null,
  headingCount: null,
  canonical: null,
  robotsNoindex: null,
  cacheControl: null,
  contentSecurityPolicy: null,
  contentSecurityPolicyReportOnly: null,
  frameOptions: null,
};

async function fixture(t, handler) {
  const server = createServer(handler).listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => {
    server.closeAllConnections();
    return new Promise(resolve => server.close(resolve));
  });
  return String(server.address().port);
}

async function measurement(port, path, kind = "html") {
  const output = kind === "html"
    ? await run(port, path)
    : await run(port, path).then(assert.fail, error => {
      assert.equal(error.code, 1);
      return error;
    });
  assert.equal(output.stderr, "");
  const report = JSON.parse(output.stdout);
  assert.deepEqual(Object.keys(report).sort(), [
    "bytes", "checks", "format", "kind", "observedAt", "path", "revision", "status",
  ]);
  assert.equal(report.format, "veydris-page-1");
  assert.equal(report.path, path);
  assert.equal(report.kind, kind);
  assert.equal(new Date(report.observedAt).toISOString(), report.observedAt);
  if (kind !== "html") assert.deepEqual(report.checks, missingChecks);
  assert.doesNotMatch(output.stdout, /private\.invalid|fixture-secret|127\.0\.0\.1/);
  return report;
}

test("measures real before and after HTML on one exact path per run and redacts observed values", async t => {
  const observed = [];
  const path = "/Docs/release/Page-1_/";
  const beforeHtml = '<title>  </title><main><template><h1>Ghost</h1></template></main>';
  const afterHtml = `<!doctype html><html lang="en"><head>
  <title>fixture-secret</title><meta name="Viewport" content="width=device-width">
  <link rel="alternate canonical" href="https://private.invalid/fixture-secret">
  <meta name="robots" content="follow, NOINDEX">
  </head><body><h1>Main</h1><h3>Next</h3><svg><title>SVG</title></svg>
  <img src="https://private.invalid/asset"></body></html>`;
  const beforePort = await fixture(t, (req, res) => {
    observed.push([req.method, req.url, req.headers.host, req.headers.cookie, req.headers.authorization]);
    res.writeHead(200, { ...htmlHeaders, "X-Veydris-Build-Revision": "fixture-secret" }).end(beforeHtml);
  });
  const afterPort = await fixture(t, (req, res) => {
    observed.push([req.method, req.url, req.headers.host, req.headers.cookie, req.headers.authorization]);
    res.writeHead(200, {
      ...htmlHeaders,
      "X-Veydris-Build-Revision": "AB".repeat(20),
      "Cache-Control": "no-store",
      "Content-Security-Policy": "default-src 'none'",
      "Content-Security-Policy-Report-Only": "report-uri https://private.invalid/fixture-secret",
      "X-Frame-Options": "DENY",
      "Set-Cookie": "session=fixture-secret",
    }).end(afterHtml);
  });

  const before = await measurement(beforePort, path);
  const after = await measurement(afterPort, path);
  assert.deepEqual(before.checks, {
    title: false, language: false, viewport: false, headingCount: 0, canonical: false,
    robotsNoindex: false, cacheControl: false, contentSecurityPolicy: false,
    contentSecurityPolicyReportOnly: false, frameOptions: false,
  });
  assert.deepEqual(after.checks, {
    title: true, language: true, viewport: true, headingCount: 2, canonical: true,
    robotsNoindex: true, cacheControl: true, contentSecurityPolicy: true,
    contentSecurityPolicyReportOnly: true, frameOptions: true,
  });
  assert.equal(before.revision, null);
  assert.equal(after.revision, "ab".repeat(20));
  assert.equal(before.bytes, Buffer.byteLength(beforeHtml));
  assert.equal(after.bytes, Buffer.byteLength(afterHtml));
  assert.equal(after.status, 200);
  assert.deepEqual(observed, [
    ["GET", path, `127.0.0.1:${beforePort}`, undefined, undefined],
    ["GET", path, `127.0.0.1:${afterPort}`, undefined, undefined],
  ]);
});

test("rejects invalid input before dispatch and never echoes it", async t => {
  let requests = 0;
  const port = await fixture(t, (_req, res) => {
    requests++;
    res.end();
  });
  const invalid = [
    [port], ["1023", "/"], ["65536", "/"], ["3e3", "/"],
    [port, "https://owner:fixture-secret@private.invalid/"], [port, "//private.invalid/"],
    [port, "/resource?token=fixture-secret"], [port, "/resource#fragment"],
    [port, "/ok\n"], [port, "/a b"], [port, "/bad\\path"], [port, "/%xx"], [port, "/" + "a".repeat(129)],
    [port, "/", "extra"],
  ];
  for (const args of invalid) {
    await assert.rejects(run(...args), error => {
      assert.equal(error.code, 2);
      assert.equal(error.stdout, "");
      assert.match(error.stderr, /^Usage: node scripts\/check-page\.mjs /);
      assert.doesNotMatch(error.stderr, /fixture-secret|private\.invalid/);
      return true;
    });
  }
  assert.equal(requests, 0);
});

test("records redirect status without following the destination", async t => {
  const paths = [];
  const port = await fixture(t, (req, res) => {
    paths.push(req.url);
    res.writeHead(302, { ...htmlHeaders, Location: "/fixture-secret" }).end("<title>fixture-secret</title>");
  });
  const report = await measurement(port, "/", "redirect");
  assert.equal(report.status, 302);
  assert.equal(report.bytes, null);
  assert.deepEqual(paths, ["/"]);
});

test("suppresses comparison evidence for HTTP failures, login walls and error documents", async t => {
  const cases = {
    "/denied": [401, "<title>Example</title>", "blocked"],
    "/throttled": [429, "<title>Example</title>", "blocked"],
    "/down": [503, "<title>Example</title>", "error"],
    "/missing": [404, "<title>Example</title>", "error"],
    "/login-wall": [200, '<title>Example</title><form><input type="PASSWORD"></form>', "blocked"],
    "/sign-in": [200, "<title>Example | Sign in</title>", "blocked"],
    "/challenge": [200, "<title>Just a moment...</title>", "blocked"],
    "/refresh": [200, '<meta http-equiv="refresh" content="0; url=https://private.invalid">', "blocked"],
    "/error-page": [200, "<title>Example</title><h1>Something went wrong</h1>", "error"],
    "/empty": [200, "", "unsupported"],
  };
  const port = await fixture(t, (req, res) => {
    const [status, body] = cases[req.url];
    res.writeHead(status, { ...htmlHeaders, "Cache-Control": "no-cache" }).end(body);
  });
  for (const [path, [status, body, kind]] of Object.entries(cases)) {
    const report = await measurement(port, path, kind);
    assert.equal(report.status, status);
    assert.equal(report.bytes, status === 200 ? Buffer.byteLength(body) : null);
  }
});

test("leaves unsupported and incomplete content unmeasured", async t => {
  const port = await fixture(t, (req, res) => {
    if (req.url === "/api") return res.writeHead(200, { "Content-Type": "application/json" }).end("{}");
    if (req.url === "/range") return res.writeHead(206, htmlHeaders).end("<title>Partial</title>");
    if (req.url === "/compressed") {
      return res.writeHead(200, { ...htmlHeaders, "Content-Encoding": "gzip" }).end("fixture-secret");
    }
    if (req.url === "/interrupted") {
      res.writeHead(200, htmlHeaders);
      res.write("<title>Example</title>", () => res.socket?.destroy());
      return;
    }
    assert.fail("unexpected fixture request");
  });
  await measurement(port, "/api", "unsupported");
  await measurement(port, "/range", "partial");
  await measurement(port, "/compressed", "unsupported");
  assert.equal((await measurement(port, "/interrupted", "partial")).status, 200);
});

test("accepts exactly 64 KiB and withholds checks for declared and streamed overflow", async t => {
  const cap = 64 * 1024;
  const title = "<title>Example</title>";
  const body = title.padEnd(cap, " ");
  const port = await fixture(t, (req, res) => {
    if (req.url === "/declared") {
      res.writeHead(200, { ...htmlHeaders, "Content-Length": cap + 1 }).end(body + " ");
    } else {
      res.writeHead(200, htmlHeaders);
      res.write(body);
      res.end(req.url === "/streamed" ? " " : undefined);
    }
  });

  assert.equal((await measurement(port, "/exact")).bytes, cap);
  assert.equal((await measurement(port, "/declared", "partial")).bytes, null);
  assert.equal((await measurement(port, "/streamed", "partial")).bytes, cap);
});

test("uses one overall deadline even when the server keeps sending data", async t => {
  const port = await fixture(t, (_req, res) => {
    res.writeHead(200, htmlHeaders);
    res.write("<title>Example</title>");
    const interval = setInterval(() => res.write(" "), 100);
    res.once("close", () => clearInterval(interval));
  });

  const started = performance.now();
  const report = await measurement(port, "/", "partial");
  assert.equal(report.status, 200);
  assert.ok(report.bytes > 22);
  assert.ok(performance.now() - started >= 4_900);
});

test("returns a timestamped missing-evidence envelope if no HTTP response is available", async t => {
  const port = await fixture(t, req => req.socket.destroy());
  const report = await measurement(port, "/", "unavailable");
  assert.equal(report.status, null);
  assert.equal(report.bytes, null);
  assert.equal(report.revision, null);
});
