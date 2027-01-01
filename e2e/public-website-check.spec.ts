import { expect, test } from "@playwright/test";
import { PUBLIC_PAGES } from "../src/config/discovery";

test("a visitor discovers public pages and sees real HTTP results without signing in", async ({ page, baseURL }) => {
  await page.goto("/");
  const check = page.getByRole("region", { name: "Check public pages" });
  const address = check.getByRole("textbox", { name: "Website URL" });
  await address.fill("https://example.test/");
  await check.getByRole("button", { name: "Check website" }).click();
  await expect(check.getByRole("alert")).toContainText("checks the Veydris site you are on");

  await address.fill(baseURL!);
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
  await expect(check.getByText("/docs: HTTP 503.", { exact: false })).toBeVisible();
  await expect(check.getByText(/Missing from the sitemap/)).toBeVisible();
  expect(fetched).toEqual([origin + "/docs"]);

  available = true;
  await check.getByRole("button", { name: "Check again" }).click();
  await expect(check.getByText("1 of 1 checked pages returned HTML successfully.")).toBeVisible();
  await expect(check.getByText("/docs: HTTP 503.", { exact: false })).toHaveCount(0);
  expect(fetched).toEqual([origin + "/docs", origin + "/docs"]);
});

test("a visitor can find the command for checking their own local application", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("link", { name: "Check your own app locally" }).click();
  await expect(page).toHaveURL(/\/docs#local-route-check$/);
  await expect(page.getByRole("heading", { name: "Check your local app’s public routes" })).toBeVisible();
  await expect(page.getByText("node scripts/check-public-routes.mjs 3000", { exact: true })).toBeVisible();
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
