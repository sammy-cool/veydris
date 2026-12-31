import { pathToFileURL } from "node:url";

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

export async function smokeLive(base, request = fetch) {
  const origin = new URL(base);
  if (origin.protocol !== "https:" || origin.username || origin.password || origin.pathname !== "/" || origin.search || origin.hash) {
    throw new Error("Provide an HTTPS origin without credentials, path, query or fragment");
  }
  const checks = [
    ...publicPages.map(([path, heading]) => [path, 200, async (r) => {
      if (!r.headers.get("content-type")?.includes("text/html")) return false;
      const html = await r.text();
      return html.includes(heading);
    }]),
    ["/api/health?strict=true", 200, async (r) => {
      const data = await r.json();
      return data.status === "healthy" && data.database?.status === "connected";
    }],
    ["/robots.txt", 200, async (r) => {
      const lines = (await r.text()).split(/\r?\n/).map((line) => line.trim());
      return lines.includes("Disallow: /dashboard") &&
        lines.includes(`Sitemap: ${new URL("/sitemap.xml", origin).href}`) &&
        !lines.some((line) => /^Disallow:\s*\/docs(?:\/|$)/i.test(line));
    }],
    ["/sitemap.xml", 200, async (r) => hasExpectedSitemap(await r.text(), origin)],
    ["/dashboard", 307, async (r) => {
      const location = r.headers.get("location");
      if (!location) return false;
      const destination = new URL(location, origin);
      return destination.origin === origin.origin && destination.pathname === "/login" && destination.searchParams.get("from") === "/dashboard";
    }],
  ];
  const results = [];
  for (const [path, status, validate] of checks) {
    try {
      const response = await request(new URL(path, origin), {
        redirect: "manual",
        cache: "no-store",
        signal: AbortSignal.timeout(90_000),
      });
      const passed = response.status === status && await validate(response);
      results.push({ path, passed, status: response.status });
    } catch {
      results.push({ path, passed: false, status: null });
    }
  }
  return results;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const results = await smokeLive(process.argv[2] || process.env.RENDER_APP_URL || "https://veydris.onrender.com");
    for (const { path, passed, status } of results) {
      console.log(`${passed ? "PASS" : "FAIL"} ${path} (${status ?? "request failed"})`);
    }
    if (results.some((result) => !result.passed)) process.exitCode = 1;
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
