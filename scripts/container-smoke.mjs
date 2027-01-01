import { networkInterfaces } from "node:os";
import { pathToFileURL } from "node:url";
import { setTimeout as sleep } from "node:timers/promises";

// The CLI only contacts its own loopback interface. No deployment URLs or secrets.
const origin = "http://127.0.0.1:3000";
const options = () => ({ redirect: "manual", cache: "no-store", signal: AbortSignal.timeout(3000) });

export function assertRuntimeIsolation(uid, interfaces) {
  if (!Number.isInteger(uid) || uid <= 0) throw new Error("Expected a non-root container user");
  const addresses = Object.values(interfaces).flat().filter(Boolean);
  if (!addresses.length || !addresses.every((address) => address.internal)) {
    throw new Error("Expected loopback-only container networking");
  }
}

export async function checkReadiness(request = fetch) {
  const response = await request(`${origin}/api/health?strict=true`, options());
  if (response.status !== 200) {
    await response.body?.cancel();
    throw new Error("Strict readiness did not return HTTP 200");
  }
  const data = await response.json();
  if (data.status !== "healthy" || data.database?.status !== "connected" ||
      !response.headers.get("cache-control")?.includes("no-store")) {
    throw new Error("Strict readiness contract failed");
  }
  if (data.engineStatusBasis !== "configuration_not_probe" || data.engines?.dastScanner !== "paused" ||
      data.engines?.stressWorkerPool !== "model_only" || data.engines?.astSastAnalyzer !== "not_probed" ||
      data.system !== undefined || data.environmentAudit !== undefined) {
    throw new Error("Public health evidence or privacy contract failed");
  }
  return data.buildRevision ?? null;
}

export async function checkPerimeter(request = fetch) {
  const dashboard = await request(`${origin}/dashboard`, options());
  const location = dashboard.headers.get("location");
  await dashboard.body?.cancel();
  if (dashboard.status !== 307 || !location) throw new Error("Expected dashboard login redirect");
  const redirect = new URL(location, origin);
  if (redirect.protocol !== "http:" || !["localhost", "127.0.0.1"].includes(redirect.hostname) ||
      redirect.port !== "3000" || redirect.username || redirect.password || redirect.pathname !== "/login" ||
      redirect.searchParams.get("from") !== "/dashboard") {
    throw new Error("Unexpected login redirect destination");
  }
  for (const route of ["/api/targets", "/api/scans", "/api/settings/webhook"]) {
    const response = await request(`${origin}${route}`, options());
    await response.body?.cancel();
    if (response.status !== 401) throw new Error(`Unauthenticated perimeter failed for ${route}`);
  }
  const home = await request(`${origin}/`, options());
  const html = await home.text();
  if (home.status !== 200 || !home.headers.get("content-type")?.includes("text/html") ||
      !home.headers.get("content-security-policy") || !html.includes("Veydris")) {
    throw new Error("Public homepage contract failed");
  }
}

export async function waitForReadiness({ request = fetch, attempts = 30, pause = () => sleep(2000) } = {}) {
  for (let attempt = 0; attempt < attempts; attempt++) {
    try {
      return await checkReadiness(request);
    } catch (error) {
      if (attempt === attempts - 1) throw error;
      await pause();
    }
  }
  throw new Error("No readiness attempts configured");
}

export function assertBuildRevision(actual, expected) {
  if (expected && actual !== expected) throw new Error("Container build revision does not match the expected Git commit");
}

async function main() {
  assertRuntimeIsolation(process.getuid?.(), networkInterfaces());
  const revision = await waitForReadiness();
  assertBuildRevision(revision, process.env.VEYDRIS_EXPECTED_REVISION);
  await checkPerimeter();
  console.log("PASS: non-root, loopback-only, strict database readiness, public health evidence, anonymous perimeter and homepage");
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((error) => {
    console.error(`Container acceptance failed: ${error.message}`);
    process.exitCode = 1;
  });
}
