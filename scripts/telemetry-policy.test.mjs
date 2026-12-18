import assert from "node:assert/strict";
import { test } from "node:test";
import { resolveTelemetryConfig } from "../src/config/telemetry-policy.mjs";

const config = {
  NEXT_PUBLIC_SENTINEL_ENABLED: "true",
  NEXT_PUBLIC_SENTINEL_URL: "https://telemetry.example.test/sdk.js",
  NEXT_PUBLIC_SENTINEL_PROJECT_ID: "example-project",
  NEXT_PUBLIC_SENTINEL_KEY: "example-public-ingest-key",
};

test("telemetry is disabled by default and requires explicit opt-in", () => {
  for (const env of [{}, { ...config, NEXT_PUBLIC_SENTINEL_ENABLED: undefined }, { ...config, NEXT_PUBLIC_SENTINEL_ENABLED: "false" }]) {
    const result = resolveTelemetryConfig(env);
    assert.equal(result.enabled, false);
    assert.equal(result.origin, "");
    assert.equal(result.scriptUrl, "");
    assert.equal(result.publicKey, "");
  }
});

test("requires an explicit HTTPS URL, project and public ingest key", () => {
  for (const key of ["NEXT_PUBLIC_SENTINEL_URL", "NEXT_PUBLIC_SENTINEL_PROJECT_ID", "NEXT_PUBLIC_SENTINEL_KEY"]) {
    assert.equal(resolveTelemetryConfig({ ...config, [key]: " " }).enabled, false);
  }
  for (const url of ["not a URL", "http://telemetry.example.test/sdk.js", "https://name:pass@telemetry.example.test/sdk.js", "https://telemetry.example.test/sdk.js#fragment", "javascript:alert(1)"]) {
    assert.equal(resolveTelemetryConfig({ ...config, NEXT_PUBLIC_SENTINEL_URL: url }).enabled, false);
  }
});

test("approved configuration exposes only the explicitly provided settings", () => {
  assert.deepEqual(resolveTelemetryConfig(config), {
    enabled: true,
    scriptUrl: config.NEXT_PUBLIC_SENTINEL_URL,
    origin: "https://telemetry.example.test",
    projectId: config.NEXT_PUBLIC_SENTINEL_PROJECT_ID,
    publicKey: config.NEXT_PUBLIC_SENTINEL_KEY,
    serviceName: "veydris",
  });
  assert.equal(resolveTelemetryConfig({ ...config, NEXT_PUBLIC_SENTINEL_SERVICE: " staging " }).serviceName, "staging");
});

test("SDK configuration and Next.js CSP agree on the permitted telemetry origin", async () => {
  const { spawnSync } = await import("node:child_process");
  const script = `import nextConfig from './next.config.mjs';
import { getTelemetryConfig } from './src/config/telemetry.ts';
const rules = await nextConfig.headers();
console.log(JSON.stringify({ telemetry: getTelemetryConfig(), csp: rules[0].headers.find(h => h.key === 'Content-Security-Policy').value }));`;
  for (const flag of ["true", "false", ""]) {
    const result = spawnSync(process.execPath, ["--experimental-strip-types", "--input-type=module", "-e", script], {
      cwd: new URL("../", import.meta.url),
      env: { ...process.env, ...config, NODE_ENV: "production", NEXT_PUBLIC_SENTINEL_ENABLED: flag },
      encoding: "utf8",
      timeout: 10000,
    });
    assert.ifError(result.error);
    assert.equal(result.status, 0, result.stderr);
    const { telemetry, csp } = JSON.parse(result.stdout);
    assert.equal(telemetry.enabled, flag === "true");
    assert.equal(telemetry.origin, flag === "true" ? "https://telemetry.example.test" : "");
    for (const directive of ["script-src", "connect-src"]) {
      const source = csp.split(";").map(part => part.trim()).find(part => part.startsWith(`${directive} `));
      assert.ok(source);
      assert.equal(source.split(" ").includes("https://telemetry.example.test"), flag === "true");
    }
    assert.match(csp, /frame-ancestors 'none'/);
  }
});
