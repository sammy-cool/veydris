import assert from "node:assert/strict";
import { test } from "node:test";
import { readFileSync } from "node:fs";
import { checkReadiness, checkPerimeter, assertRuntimeIsolation, waitForReadiness, assertBuildRevision } from "./container-smoke.mjs";

const health = (overrides = {}, headers = { "cache-control": "no-store, private" }) => Response.json({
  status: "healthy", database: { status: "connected" }, engineStatusBasis: "configuration_not_probe",
  engines: { dastScanner: "paused", stressWorkerPool: "model_only", astSastAnalyzer: "not_probed" }, ...overrides,
}, { headers });
const good = async (url, options) => {
  const parsed = new URL(url);
  assert.equal(parsed.origin, "http://127.0.0.1:3000");
  assert.equal(options.redirect, "manual");
  assert.ok(options.signal instanceof AbortSignal);
  if (parsed.pathname === "/api/health") {
    assert.equal(parsed.search, "?strict=true");
    return health();
  }
  if (parsed.pathname === "/dashboard") return new Response(null, { status: 307, headers: { location: "/login?from=%2Fdashboard" } });
  if (parsed.pathname.startsWith("/api/")) return new Response(null, { status: 401 });
  if (parsed.pathname === "/") return new Response("<h1>Veydris</h1>", { headers: { "content-type": "text/html", "content-security-policy": "default-src 'self'" } });
  throw new Error("unexpected route");
};

test("container readiness and perimeter contracts pass", async () => {
  await checkReadiness(good);
  await checkPerimeter(good);
});

test("readiness rejects degraded, cached, misleading or privileged health", async () => {
  for (const response of [health({ status: "degraded" }), health({}, {}), health({ engines: { dastScanner: "active" } }), health({ system: {} }), new Response(null, { status: 503 })]) {
    await assert.rejects(checkReadiness(async () => response));
  }
});

test("readiness retries bounded times and fails closed", async () => {
  let count = 0;
  let pauses = 0;
  await waitForReadiness({ attempts: 3, pause: async () => { pauses++; }, request: async () => ++count === 3 ? health() : new Response(null, { status: 503 }) });
  assert.equal(count, 3);
  assert.equal(pauses, 2);
  count = 0;
  await assert.rejects(waitForReadiness({ attempts: 2, pause: async () => {}, request: async () => { count++; throw new Error("offline"); } }), /offline/);
  assert.equal(count, 2);
});

test("perimeter rejects external redirects, anonymous access and missing CSP", async () => {
  for (const [path, replacement] of [
    ["/dashboard", () => new Response(null, { status: 307, headers: { location: "https://elsewhere.example/login?from=%2Fdashboard" } })],
    ["/api/targets", () => new Response(null, { status: 200 })],
    ["/", () => new Response("Veydris", { headers: { "content-type": "text/html" } })],
  ]) {
    await assert.rejects(checkPerimeter((url, options) => new URL(url).pathname === path ? replacement() : good(url, options)));
  }
});

test("runtime isolation contract rejects root, unknown UID and external interfaces", () => {
  const internal = { lo: [{ internal: true }] };
  assert.doesNotThrow(() => assertRuntimeIsolation(1001, internal));
  assert.throws(() => assertRuntimeIsolation(0, internal));
  assert.throws(() => assertRuntimeIsolation(undefined, internal));
  assert.throws(() => assertRuntimeIsolation(1001, {}));
  assert.throws(() => assertRuntimeIsolation(1001, { ...internal, eth0: [{ internal: false }] }));
});

test("container acceptance rejects healthy builds with missing or different revisions", async () => {
  const expected = "a".repeat(40);
  const revision = await waitForReadiness({ request: async () => health({ buildRevision: expected }) });
  assert.doesNotThrow(() => assertBuildRevision(revision, expected));
  assert.throws(() => assertBuildRevision("b".repeat(40), expected), /does not match/);
  assert.throws(() => assertBuildRevision(null, expected), /does not match/);
  assert.doesNotThrow(() => assertBuildRevision(null));
});

test("release workflow orders local image acceptance before login and publish", () => {
  const workflow = readFileSync(new URL("../.github/workflows/docker-publish.yml", import.meta.url), "utf8");
  assert.match(workflow, /load: true\s+push: false/);
  assert.match(workflow, /build-args: VEYDRIS_BUILD_REVISION=/);
  assert.match(workflow, /VEYDRIS_EXPECTED_REVISION:/);
  const acceptance = workflow.indexOf("bash scripts/container-acceptance.sh");
  assert.ok(acceptance > 0 && acceptance < workflow.indexOf("docker/login-action"));
  assert.ok(workflow.indexOf("docker tag \"$ACCEPTED_IMAGE\"") > acceptance);
  assert.ok(workflow.indexOf("docker push \"$tag\"") > acceptance);
  assert.doesNotMatch(workflow, /push: true|continue-on-error/);
});

test("acceptance probes consume actual loopback HTTP responses without following redirects", async () => {
  const { createServer } = await import("node:http");
  const seen = [];
  const server = createServer(async (req, res) => {
    seen.push(req.url);
    const response = await good(`http://127.0.0.1:3000${req.url}`, { redirect: "manual", signal: new AbortController().signal });
    res.writeHead(response.status, Object.fromEntries(response.headers));
    res.end(Buffer.from(await response.arrayBuffer()));
  });
  await new Promise((resolve, reject) => { server.once("error", reject); server.listen(0, "127.0.0.1", resolve); });
  try {
    const request = (url, options) => fetch(url.replace("127.0.0.1:3000", `127.0.0.1:${server.address().port}`), options);
    await checkReadiness(request);
    await checkPerimeter(request);
    assert.deepEqual(seen, ["/api/health?strict=true", "/dashboard", "/api/targets", "/api/scans", "/api/settings/webhook", "/"]);
  } finally {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }
});
