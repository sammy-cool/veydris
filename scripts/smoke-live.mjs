import { pathToFileURL } from "node:url";

export async function smokeLive(base, request = fetch) {
  const origin = new URL(base);
  if (origin.protocol !== "https:" || origin.username || origin.password || origin.pathname !== "/" || origin.search || origin.hash) {
    throw new Error("Provide an HTTPS origin without credentials, path, query or fragment");
  }
  const checks = [
    ["/", 200, async (r) => (await r.text()).includes("Veydris")],
    ["/api/health?strict=true", 200, async (r) => {
      const data = await r.json();
      return data.status === "healthy" && data.database?.status === "connected";
    }],
    ["/robots.txt", 200, async (r) => (await r.text()).includes("Disallow: /dashboard")],
    ["/sitemap.xml", 200, async (r) => (await r.text()).includes("<urlset")],
    ["/dashboard", 307, async (r) => {
      const location = r.headers.get("location");
      if (!location) return false;
      const destination = new URL(location, origin);
      return destination.origin === origin.origin && destination.pathname === "/login";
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
