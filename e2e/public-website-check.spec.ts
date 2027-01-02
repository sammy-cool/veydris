import { expect, test } from "@playwright/test";
import { PUBLIC_PAGES } from "../src/config/discovery";

test("a visitor discovers public pages and sees real HTTP results without signing in", async ({ page }) => {
  await page.goto("/");
  const check = page.getByRole("region", { name: "Check public pages" });
  await expect(check.getByRole("textbox")).toHaveCount(0);
  await check.getByRole("button", { name: "Check website" }).click();
  const count = Object.keys(PUBLIC_PAGES).length;
  await expect(check.getByText(`${count} of ${count} checked pages returned HTML successfully.`)).toBeVisible();
  if (process.env.VEYDRIS_TEST_EXPECTED_REVISION) {
    await expect(check.getByText(process.env.VEYDRIS_TEST_EXPECTED_REVISION, { exact: true })).toBeVisible();
  }
  await check.getByText("See checked pages").click();
  for (const { path } of Object.values(PUBLIC_PAGES)) {
    await expect(check.getByRole("listitem").filter({ has: page.getByText(path, { exact: true }) })).toContainText("HTTP 200");
  }
  await expect(check.getByRole("listitem").filter({ has: page.getByText("/", { exact: true }) }))
    .toContainText("Page title present");
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(
    await page.evaluate(() => innerWidth + 1)
  );
});

test("reports a failed public page, ignores other sitemap entries, and recovers on recheck", async ({ page, baseURL }) => {
  const origin = new URL(baseURL!).origin;
  const entries = [origin + "/docs", origin + "/dashboard", origin + "/api/health", "https://unrelated.example/docs"];
  const sitemapEntries = entries.map(url => `<url><loc>${url}</loc></url>`).join("");
  const fetched: string[] = [];
  let available = false;
  await page.route("**/sitemap.xml", route => route.fulfill({
    contentType: "application/xml",
    body: `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">${sitemapEntries}</urlset>`,
  }));
  await page.route(url => entries.includes(url.href), route => {
    fetched.push(route.request().url());
    if (!available) return route.fulfill({ status: 503 });
    return route.continue();
  });

  await page.goto("/");
  const check = page.getByRole("region", { name: "Check public pages" });
  await check.getByRole("button", { name: "Check website" }).click();
  await expect(check.getByText("0 of 1 checked pages returned HTML successfully.")).toBeVisible();
  await check.getByText("See checked pages").click();
  const docsResult = check.getByRole("listitem").filter({ has: page.getByText("/docs", { exact: true }) });
  await expect(docsResult).toContainText("HTTP 503");
  await expect(check.getByText(/Missing from the sitemap/)).toBeVisible();
  expect(fetched).toEqual([origin + "/docs"]);

  available = true;
  await check.getByRole("button", { name: "Check again" }).click();
  await expect(check.getByText("1 of 1 checked pages returned HTML successfully.")).toBeVisible();
  await expect(check.getByText(/HTTP 503/)).toHaveCount(0);
  expect(fetched).toEqual([origin + "/docs", origin + "/docs"]);
});

test("prioritizes a failing homepage even when the sitemap lists docs first", async ({ page, baseURL }) => {
  const home = new URL("/", baseURL!).href;
  const docs = new URL("/docs", baseURL!).href;
  await page.route("**/sitemap.xml", route => route.fulfill({
    contentType: "application/xml",
    body: `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>${docs}</loc></url><url><loc>${home}</loc></url></urlset>`,
  }));
  await page.route(docs, route => route.fulfill({ status: 404 }));
  await page.route(home, route => route.request().isNavigationRequest()
    ? route.continue()
    : route.fulfill({ status: 503 }));

  await page.goto("/");
  const check = page.getByRole("region", { name: "Check public pages" });
  await check.getByRole("button", { name: "Check website" }).click();
  await expect(check.getByText("0 of 2 checked pages returned HTML successfully.")).toBeVisible();
  const firstFinding = check.getByRole("region", { name: "Start here", exact: true });
  await expect(firstFinding.getByRole("heading", { name: "Start here", exact: true })).toBeVisible();
  await expect(firstFinding.getByText("/", { exact: true })).toBeVisible();
  await expect(firstFinding).toContainText("HTTP 503");
  await expect(firstFinding).toContainText("Check the server logs");

  await check.getByText("See checked pages").click();
  const docsResult = check.getByRole("listitem").filter({ has: page.getByText("/docs", { exact: true }) });
  await expect(docsResult).toBeVisible();
  await expect(docsResult).toContainText("HTTP 404");
});

test("keeps the previous report visible during a delayed recheck and after it fails", async ({ page, baseURL }) => {
  const docs = new URL("/docs", baseURL!).href;
  const recheckRequested = Promise.withResolvers<void>();
  const releaseRecheck = Promise.withResolvers<void>();
  let rechecking = false;
  await page.route("**/sitemap.xml", async route => {
    if (rechecking) {
      recheckRequested.resolve();
      await releaseRecheck.promise;
      await route.fulfill({ status: 503 });
      return;
    }
    await route.fulfill({
      contentType: "application/xml",
      body: `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>${docs}</loc></url></urlset>`,
    });
  });
  await page.route(docs, route => route.fulfill({ contentType: "text/html", body: "<h1>Docs</h1>" }));

  await page.goto("/");
  const check = page.getByRole("region", { name: "Check public pages" });
  const result = check.getByText("1 of 1 checked pages returned HTML successfully.");
  await check.getByRole("button", { name: "Check website" }).click();
  await expect(result).toBeVisible();
  await check.getByText("Share summary", { exact: true }).click();
  const markdown = check.getByRole("textbox", { name: "Public check Markdown" });
  await expect(markdown).not.toHaveValue(/Previous result/);

  rechecking = true;
  try {
    await check.getByRole("button", { name: "Check again" }).click();
    await recheckRequested.promise;
    const status = check.getByRole("status", { name: "Website check progress" });
    await expect(status).toBeVisible();
    await expect(status).toHaveText("Reading the sitemap…");
    await expect(result).toBeVisible();
    await expect(markdown).toHaveValue(/Previous result.*A recheck was in progress/);
    await expect(check.getByRole("alert")).toHaveCount(0);
  } finally {
    releaseRecheck.resolve();
  }

  await expect(check.getByRole("alert")).toContainText("The sitemap could not be opened");
  await expect(check.getByText("Previous result", { exact: true })).toBeVisible();
  await expect(result).toBeVisible();
  await expect(markdown).toHaveValue(/Previous result.*A more recent check did not produce a report/);
});

test("a visitor can find the command for checking their own local application", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("link", { name: "Check your own app locally" }).click();
  await expect(page).toHaveURL(/\/docs#local-route-check$/);
  await expect(page.getByRole("heading", { name: "Check your local app’s public routes" })).toBeVisible();
  await expect(page.getByText("node scripts/check-public-routes.mjs 3000", { exact: true })).toBeVisible();
});

test("explains an empty HTML title without loading resources from the response", async ({ page, baseURL }) => {
  const docs = new URL("/docs", baseURL!).href;
  const resource = new URL("/title-evidence-fixture.png", baseURL!).href;
  let loads = 0;
  let fixed = false;
  await page.route(resource, async route => {
    loads++;
    await route.abort();
  });
  await page.route("**/sitemap.xml", route => route.fulfill({
    contentType: "application/xml",
    body: `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>${docs}</loc></url></urlset>`,
  }));
  await page.route(docs, route => route.fulfill({
    contentType: "text/html",
    body: `<!doctype html><html><head><title>${fixed ? "Documentation" : " "}</title></head><body><img src="${resource}" alt=""></body></html>`,
  }));
  await page.goto("/");
  const check = page.getByRole("region", { name: "Check public pages" });
  await check.getByRole("button", { name: "Check website" }).click();
  await expect(check.getByText("1 of 1 checked pages returned HTML successfully.")).toBeVisible();
  const finding = check.getByRole("region", { name: "Start here" });
  await expect(finding).toContainText("The HTML head has no page title.");
  await expect(finding).toContainText("Add a descriptive title in the page’s HTML head");
  fixed = true;
  await check.getByRole("button", { name: "Check again" }).click();
  await expect(check.getByRole("region", { name: "Changes since the previous check" })).toContainText("Title now present on /docs.");
  await check.getByText("Share summary", { exact: true }).click();
  await expect(check.getByRole("textbox", { name: "Public check Markdown" })).toHaveValue(/Title now present: `/);
  expect(loads).toBe(0);
});

test("explains a sitemap noindex conflict and clears it after a recheck", async ({ page, baseURL }) => {
  const docs = new URL("/docs", baseURL!).href;
  let excluded = true;
  await page.route("**/sitemap.xml", route => route.fulfill({
    contentType: "application/xml",
    body: `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>${docs}</loc></url></urlset>`,
  }));
  await page.route(docs, route => route.fulfill({
    contentType: "text/html",
    body: `<!doctype html><head><title>Docs</title>${excluded ? '<meta name="robots" content="noindex">' : ""}</head>`,
  }));
  await page.goto("/");
  const check = page.getByRole("region", { name: "Check public pages" });
  await check.getByRole("button", { name: "Check website" }).click();
  const finding = check.getByRole("region", { name: "Start here" });
  await expect(finding).toContainText("its robots meta tag says noindex");
  await expect(finding).toContainText("If the exclusion is intentional, remove the URL from the sitemap.");
  await check.getByText("See checked pages").click();
  await expect(check.getByRole("listitem")).toContainText("HTTP 200 · HTML · Page title present · Robots meta tag: noindex");

  excluded = false;
  await check.getByRole("button", { name: "Check again" }).click();
  await expect(finding).toContainText("Missing from the sitemap.");
  await expect(check.getByRole("region", { name: "Changes since the previous check" })).toContainText("Robots meta exclusion removed from the HTML head on /docs.");
  await expect(check.getByText("noindex", { exact: true })).toHaveCount(0);
});

test("warns when the sitemap and page responses came from different revisions", async ({ page, baseURL }) => {
  const docs = new URL("/docs", baseURL!).href;
  await page.route("**/sitemap.xml", route => route.fulfill({
    contentType: "application/xml",
    headers: { "X-Veydris-Build-Revision": "a".repeat(40) },
    body: `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>${docs}</loc></url></urlset>`,
  }));
  await page.route(docs, route => route.fulfill({
    contentType: "text/html",
    headers: { "X-Veydris-Build-Revision": "b".repeat(40) },
    body: "<h1>Docs</h1>",
  }));
  await page.goto("/");
  const check = page.getByRole("region", { name: "Check public pages" });
  await check.getByRole("button", { name: "Check website" }).click();
  await expect(check.getByText(/Different build revisions responded/)).toBeVisible();
  await expect(check.getByText("Checked build")).toHaveCount(0);
});

test("shares a canonical finding and refreshes the summary after correction", async ({ page, context, baseURL }) => {
  const docs = new URL("/docs", baseURL!).href;
  const otherUrl = new URL("/preferred-docs", baseURL!).href;
  let preferred = otherUrl;
  let visits = 0;
  await page.route(otherUrl, async route => {
    visits++;
    await route.abort();
  });
  await page.route("**/sitemap.xml", route => route.fulfill({
    contentType: "application/xml",
    body: `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>${docs}</loc></url></urlset>`,
  }));
  await page.route(docs, route => route.fulfill({
    contentType: "text/html",
    body: `<!doctype html><head><title>Docs</title><link rel="canonical" href="${preferred}"></head>`,
  }));

  await page.goto("/");
  const check = page.getByRole("region", { name: "Check public pages" });
  const finding = check.getByRole("region", { name: "Start here" });
  await check.getByRole("button", { name: "Check website" }).click();
  await expect(finding).toContainText("The HTML canonical points to a different URL than the sitemap.");
  await expect(finding).toContainText(`Declared canonical: ${otherUrl}`);
  await expect(finding).toContainText("use it in both the sitemap and the canonical link");

  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await check.getByText("Share summary", { exact: true }).click();
  const markdown = check.getByRole("textbox", { name: "Public check Markdown" });
  await expect(markdown).toHaveValue(/The HTML canonical points to a different URL/);
  const shared = await markdown.inputValue();
  expect(shared).not.toContain(otherUrl);
  expect(shared).not.toContain(new URL(baseURL!).origin);
  await check.getByRole("button", { name: "Copy Markdown" }).click();
  await expect(check.getByRole("status", { name: "Clipboard status" })).toHaveText("Summary copied.");
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(shared);

  preferred = docs;
  await check.getByRole("button", { name: "Check again" }).click();
  await expect(finding).toContainText("Missing from the sitemap.");
  await check.getByText("Share summary", { exact: true }).click();
  await expect(markdown).not.toHaveValue(/different URL/);
  await expect(markdown).toHaveValue(/Missing from the sitemap/);
  await expect(markdown).toHaveValue(/HTML canonical now matches the sitemap: `\/docs`/);
  expect(visits).toBe(0);
});

test("finds a public page through a homepage link when the sitemap omits it", async ({ page, baseURL }) => {
  const home = new URL("/", baseURL!).href;
  const review = new URL("/review", baseURL!).href;
  await page.addInitScript(() => {
    Object.defineProperty(navigator, "clipboard", { value: {
      writeText: () => Promise.reject(new DOMException("Clipboard denied", "NotAllowedError")),
    } });
  });
  await page.route("**/sitemap.xml", route => route.fulfill({
    contentType: "application/xml",
    body: `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>${home}</loc></url></urlset>`,
  }));
  await page.route(home, route => route.request().isNavigationRequest() ? route.continue() : route.fulfill({
    contentType: "text/html",
    body: '<title>Home</title><nav><a href="/review">Review</a></nav>',
  }));
  await page.route(review, route => route.fulfill({ contentType: "text/html", body: "<title>Review</title>" }));
  await page.goto("/");
  const check = page.getByRole("region", { name: "Check public pages" });
  await check.getByRole("button", { name: "Check website" }).click();
  await expect(check.getByText("2 of 2 checked pages returned HTML successfully.")).toBeVisible();

  const finding = check.getByRole("region", { name: "Start here" });
  await expect(finding).toContainText("/review: Missing from the sitemap.");
  await check.getByText("See checked pages").click();
  const row = check.getByRole("listitem").filter({ has: page.getByText("/review", { exact: true }) });
  await expect(row).toContainText("Found on homepage · Missing from sitemap");

  await check.getByText("Share summary", { exact: true }).click();
  const markdown = check.getByRole("textbox", { name: "Public check Markdown" });
  await expect(markdown).toHaveValue(/`\/review` \(Homepage link\): HTTP 200/);
  await check.getByRole("button", { name: "Copy Markdown" }).click();
  await expect(check.getByRole("status", { name: "Clipboard status" })).toHaveText("Clipboard unavailable. Select and copy the Markdown above.");
  await expect(markdown).toBeVisible();
});
