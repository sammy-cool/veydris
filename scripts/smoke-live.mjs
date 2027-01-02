import { pathToFileURL } from "node:url";
import { BUILD_REVISION_HEADER, normalizeBuildRevision } from "../src/config/build-revision.mjs";
import { SITE_CHECK_PATH } from "../src/config/site-check.mjs";

const healthPath = "/api/health?strict=true";

// Independent deployment contract: a successful response alone does not prove
// that the intended public revision or its discovery pages were deployed.
const publicPages = [
  ["/", "Veydris"],
  ["/review", "What do you need to check?"],
  ["/docs", "Veydris documentation"],
  ["/docs/self-hosting", "Self-host Veydris"],
  ["/docs/performance-evidence", "Launch readiness and performance evidence"],
  ["/docs/security-scanning", "Security scanning with Veydris"],
];

function hasExpectedSitemap(xml, origin) {
  if (!/<urlset(?:\s|>)/.test(xml)) return false;
  const urls = Array.from(xml.matchAll(/<loc>\s*([^<]+?)\s*<\/loc>/g), (match) => match[1]);
  const expected = new Set(publicPages.map(([path]) => new URL(path, origin).href));
  return urls.length === expected.size && new Set(urls).size === expected.size && urls.every((url) => expected.has(url));
}

export async function smokeLive(base, request = fetch, { expectedRevision } = {}) {
  const expected = normalizeBuildRevision(expectedRevision);
  if (expectedRevision !== undefined && expected === null) {
    throw new Error("Expected revision must be a full 40-character Git commit SHA");
  }
  let healthRevision = null;
  const origin = new URL(base);
  if (origin.protocol !== "https:" || origin.username || origin.password || origin.pathname !== "/" || origin.search || origin.hash) {
    throw new Error("Provide an HTTPS origin without credentials, path, query or fragment");
  }
  const checks = [
    ...publicPages.map(([path, heading]) => [path, 200, async (r) => {
      if (!r.headers.get("content-type")?.includes("text/html")) return false;
      const html = await r.text();
      return html.includes(heading) && (path !== "/" || html.includes(`href="${SITE_CHECK_PATH}"`));
    }]),
    [SITE_CHECK_PATH, 307, async (r) => {
      const location = r.headers.get("location");
      if (!location) return false;
      const destination = new URL(location, origin);
      return destination.origin === origin.origin && destination.pathname === "/login" &&
        destination.searchParams.get("from") === SITE_CHECK_PATH &&
        r.headers.get("cache-control")?.includes("no-store") === true;
    }],
    [healthPath, 200, async (r) => {
      const data = await r.json();
      healthRevision = normalizeBuildRevision(data.buildRevision);
      return data.status === "healthy" && data.database?.status === "connected";
    }],
    ["/robots.txt", 200, async (r) => {
      const lines = (await r.text()).split(/\r?\n/).map((line) => line.trim());
      return lines.includes("Disallow: /dashboard") &&
        lines.includes(`Sitemap: ${new URL("/sitemap.xml", origin).href}`) &&
        !lines.some((line) => /^Disallow:\s*\/docs(?:\/|$)/i.test(line));
    }],
    ["/sitemap.xml", 200, async (r) => hasExpectedSitemap(await r.text(), origin)],
    ["/manifest.webmanifest", 200, async (r) => {
      if (!r.headers.get("content-type")?.includes("json")) return false;
      const manifest = await r.json();
      return manifest.name === "Veydris" && manifest.start_url === "/" &&
        Array.isArray(manifest.icons) && manifest.icons.some(icon => icon?.src === "/icon.svg");
    }],
    ["/dashboard", 307, async (r) => {
      const location = r.headers.get("location");
      if (!location) return false;
      const destination = new URL(location, origin);
      return destination.origin === origin.origin && destination.pathname === "/login" && destination.searchParams.get("from") === "/dashboard";
    }],
  ];
  const results = [];
  for (const [path, status, validate] of checks) {
    const verifyRevision = path !== "/dashboard" && path !== SITE_CHECK_PATH && expected !== null;
    const revisionEvidence = observedRevision => verifyRevision ? { expectedRevision: expected, observedRevision } : {};
    try {
      const response = await request(new URL(path, origin), {
        redirect: "manual",
        cache: "no-store",
        signal: AbortSignal.timeout(90_000),
      });
      const contentPassed = response.status === status && await validate(response);
      const observedRevision = path === healthPath ? healthRevision : normalizeBuildRevision(response.headers.get(BUILD_REVISION_HEADER));
      const passed = contentPassed && (!verifyRevision || observedRevision === expected);
      results.push({ path, passed, status: response.status, ...revisionEvidence(observedRevision) });
    } catch {
      results.push({ path, passed: false, status: null, ...revisionEvidence(null) });
    }
  }
  return results;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const results = await smokeLive(process.argv[2] || process.env.RENDER_APP_URL || "https://veydris.onrender.com", fetch, {
      expectedRevision: process.env.VEYDRIS_EXPECTED_REVISION || undefined,
    });
    for (const { path, passed, status, expectedRevision, observedRevision } of results) {
      console.log(`${passed ? "PASS" : "FAIL"} ${path} (${status ?? "request failed"})`);
      if (expectedRevision) {
        console.log(`  Expected revision ${expectedRevision}. Observed ${observedRevision ?? "unknown"}.`);
      }
    }
    if (results.some((result) => !result.passed)) process.exitCode = 1;
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
