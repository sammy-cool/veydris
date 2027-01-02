import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, readFile, readdir, rm } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { setTimeout as pause } from "node:timers/promises";
import { fileURLToPath } from "node:url";

const script = fileURLToPath(new URL("./traffic-smoke-local.mjs", import.meta.url));
const body = "Release fixture ✓\n";
const route = "/release-notes";
const approval = ["--confirm", "--expect", body];

async function fixture(t, respond) {
  const cwd = await mkdtemp(join(tmpdir(), "veydris-traffic-"));
  const received = [];
  let active = 0;
  let peak = 0;
  const server = createServer((req, res) => {
    received.push({ path: req.url, method: req.method, at: performance.now(), headers: req.headers });
    peak = Math.max(peak, ++active);
    res.once("close", () => active--);
    respond?.(req, res, received.length);
  });
  t.after(async () => {
    server.close();
    server.closeAllConnections();
    await rm(cwd, { recursive: true, force: true });
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  return { cwd, port: String(server.address().port), received, peak: () => peak };
}

function launch(t, cwd, args, env = process.env) {
  const child = spawn(process.execPath, [script, ...args], { cwd, env, timeout: 38_000 });
  t.after(() => child.kill());
  let stdout = "";
  let stderr = "";
  child.stdout.setEncoding("utf8").on("data", chunk => { stdout += chunk; });
  child.stderr.setEncoding("utf8").on("data", chunk => { stderr += chunk; });
  const done = once(child, "close").then(([code, signal]) => ({ code, signal, stdout, stderr }));
  return { child, done };
}

async function savedReport(cwd, result, expectedCode) {
  assert.equal(result.signal, null);
  assert.equal(result.code, expectedCode, result.stderr);
  const files = await readdir(cwd);
  assert.equal(files.length, 1);
  assert.match(files[0], /^traffic-local-[a-f\d-]+\.json$/);
  assert.equal(await readFile(join(cwd, files[0]), "utf8"), result.stdout);
  assert.ok(!result.stdout.includes("Release fixture"));
  const report = JSON.parse(result.stdout);
  assert.equal(report.format, "veydris-traffic-local-1");
  assert.equal(report.runnerVersion, 1);
  assert.equal(report.path, route);
  assert.equal(new Date(report.startedAt).toISOString(), report.startedAt);
  assert.equal(report.counts.attempted, report.attempts.length);
  assert.equal(report.counts.completed, report.counts.matched + report.counts.failed);
  assert.equal(report.counts.attempted, report.counts.completed + report.counts.cancelled);
  assert.equal(30, report.counts.attempted + report.counts.unsent);
  for (const sample of report.attempts) {
    assert.ok(sample.durationMs >= 0);
    assert.ok(sample.startedAfterMs >= 0 && sample.startedAfterMs < 30_000);
    assert.ok(sample.startedAfterMs + sample.durationMs <= report.elapsedMs);
  }
  return report;
}

test("rejects missing confirmation, invalid assertions and unsafe destinations before TCP", async t => {
  const { cwd, port, received } = await fixture(t);
  const invalid = [
    [port, route, "--expect", body], [port, route, "--confirm"],
    [port, route, "--confirm", "--expect-sha256", "not-a-digest"],
    [port, route, ...approval, "--method", "POST"], [port, route, ...approval, "--confirm"],
    [port, route, "--confirm", "--expect-file", "fixture.txt"],
    ["1023", route, ...approval], ["65536", route, ...approval],
    ["127.0.0.1", route, ...approval], [port, "https://example.invalid/", ...approval],
    ...["//another-host/", "/q?x=y", "/q#hash", "/one/../two", "/%2Fhidden", "/a\\b", "/logout", "/a\n"]
      .map(path => [port, path, ...approval]),
  ];
  for (const args of invalid) {
    const result = await launch(t, cwd, args).done;
    assert.equal(result.code, 2, JSON.stringify(args));
    assert.equal(result.stdout, "");
  }
  assert.deepEqual(received, []);
  assert.deepEqual(await readdir(cwd), []);
});

test("paces requests until the 30-second ceiling and ignores an ambient proxy", async t => {
  const proxy = await fixture(t);
  const { cwd, port, received, peak } = await fixture(t, (_, res, count) => {
    if (count >= 2 && count <= 4) setTimeout(() => res.end(body), 1_450);
    else res.end(body);
  });
  const env = {
    ...process.env, NODE_USE_ENV_PROXY: "1", NO_PROXY: "", no_proxy: "",
    HTTP_PROXY: `http://127.0.0.1:${proxy.port}`, http_proxy: `http://127.0.0.1:${proxy.port}`,
  };
  const result = await launch(t, cwd, [port, route, ...approval], env).done;
  const report = await savedReport(cwd, result, 0);
  assert.equal(report.stopReason, "time-limit");
  assert.ok(report.elapsedMs >= 30_000 && report.elapsedMs < 32_000);
  assert.ok(received.length >= 4 && received.length < 30);
  assert.equal(report.counts.attempted, received.length);
  assert.equal(report.counts.matched, received.length);
  assert.equal(peak(), 1);
  assert.deepEqual(proxy.received, []);
  for (const [index, entry] of received.entries()) {
    assert.equal(entry.method, "GET");
    assert.equal(entry.path, route);
    assert.equal(entry.headers.host, `127.0.0.1:${port}`);
    assert.equal(entry.headers.cookie, undefined);
    assert.equal(entry.headers.authorization, undefined);
    if (index > 0) {
      const spacing = report.attempts[index].startedAfterMs - report.attempts[index - 1].startedAfterMs;
      assert.ok(spacing >= 1_000, `request ${index + 1} spacing: ${spacing}ms`);
      // Socket delivery has scheduling jitter. The monotonic send timestamps above check the exact limit.
      assert.ok(entry.at - received[index - 1].at >= 900);
    }
  }
  assert.ok(report.attempts[1].durationMs >= 1_400);
});

test("matches a SHA-256 assertion and stops on the first different body", async t => {
  const { port, cwd, received } = await fixture(t, (_, res, count) => {
    res.end(count === 1 ? body : body + "extra");
  });
  const digest = createHash("sha256").update(body).digest("hex").toUpperCase();
  const result = await launch(t, cwd, [port, route, "--expect-sha256", digest, "--confirm"]).done;
  const report = await savedReport(cwd, result, 1);
  assert.equal(received.length, 2);
  assert.equal(report.stopReason, "mismatch");
  assert.deepEqual(report.attempts.map(({ outcome }) => outcome), ["matched", "mismatch"]);
  assert.ok(!result.stdout.includes(digest));
});

const failures = [
  ["redirect", 302, "http-status", res => res.writeHead(302, { location: "/unexpected" }).end()],
  ["no content", 204, "http-status", res => res.writeHead(204).end()],
  ["rate limited", 429, "http-status", res => res.writeHead(429).end()],
  ["server error", 503, "http-status", res => res.writeHead(503).end()],
  ["literal mismatch", 200, "mismatch", res => res.end(body.trimEnd())],
  ["body cap", 200, "oversize", res => res.end(Buffer.alloc(64 * 1024 + 1))],
  ["mid-body deadline", 200, "timeout", res => res.write("incomplete")],
  ["connection error", null, "connection", res => res.destroy()],
];

for (const [name, status, reason, respond] of failures) {
  test(`persists evidence and does not retry after ${name}`, async t => {
    const { port, cwd, received } = await fixture(t, (_, res) => respond(res));
    const result = await launch(t, cwd, [port, route, ...approval]).done;
    const report = await savedReport(cwd, result, 1);
    assert.deepEqual(received.map(({ path }) => path), [route]);
    assert.equal(report.stopReason, reason);
    assert.equal(report.attempts[0].status, status);
    assert.equal(report.attempts[0].outcome, reason);
    assert.equal(report.counts.failed, 1);
  });
}

for (const inFlight of [true, false]) {
  test(`SIGINT ${inFlight ? "during a request" : "between requests"} keeps evidence and stops all sends`, {
    skip: process.platform === "win32" ? "Windows child signals cannot deliver POSIX SIGINT" : false,
  }, async t => {
    const { promise: ready, resolve: requestStarted } = Promise.withResolvers();
    const { port, cwd, received } = await fixture(t, (_, res) => {
      if (inFlight) {
        res.write(body);
        requestStarted();
      } else {
        res.end(body, requestStarted);
      }
    });
    const { child, done } = launch(t, cwd, [port, route, ...approval]);
    await Promise.race([ready, done.then(result => assert.fail(result.stderr || "child exited before sending"))]);
    if (!inFlight) await pause(150);
    assert.ok(child.kill("SIGINT"));
    const report = await savedReport(cwd, await done, 130);
    assert.equal(report.stopReason, "cancelled");
    assert.equal(report.counts.cancelled, Number(inFlight));
    assert.equal(report.counts.matched, Number(!inFlight));
    assert.equal(report.counts.failed, 0);
    assert.equal(report.counts.attempted, 1);
    assert.equal(received.length, 1);
  });
}
