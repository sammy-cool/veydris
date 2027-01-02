import { expect, test } from "@playwright/test";
import { SITE_CHECK_OPT_IN, SITE_CHECK_PATH } from "../src/config/site-check.mjs";

test("checks the current instance from the URL form without cross-origin setup", async ({ page, baseURL }) => {
  await page.goto(SITE_CHECK_PATH);
  await page.getByRole("textbox", { name: "Website URL" }).fill(new URL(baseURL!).origin);
  const check = page.getByRole("region", { name: "Check public pages" });
  await check.getByRole("button", { name: "Check website" }).click();
  await expect(check.getByRole("heading", { name: "Public page results" })).toBeVisible();
  await expect(check.getByRole("alert")).toHaveCount(0);
});

test("checks an opted-in deployed site, discovers its routes, and verifies a title fix", async ({ page, baseURL }) => {
  test.setTimeout(90_000);
  const origin = "https://public-site.example";
  const headers = {
    "Access-Control-Allow-Origin": new URL(baseURL!).origin,
    "Access-Control-Expose-Headers": SITE_CHECK_OPT_IN,
  };
  const requests: string[] = [];
  let optedIn = false;
  let fixed = false;
  await page.route(`${origin}/**`, async route => {
    const path = new URL(route.request().url()).pathname;
    requests.push(path);
    expect(route.request().method()).toBe("GET");
    expect(route.request().headers().cookie).toBeUndefined();
    if (path === "/sitemap.xml") {
      const locations = ["/news", "/checkout"].map(path => `<url><loc>${origin}${path}</loc></url>`).join("");
      return route.fulfill({ headers: optedIn ? { ...headers, [SITE_CHECK_OPT_IN]: "1" } : headers,
        contentType: "application/xml", body: `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">${locations}</urlset>` });
    }
    expect(path).toBe("/news");
    return route.fulfill({ headers, contentType: "text/html", body: fixed ? "<title>News</title>" : "<h1>News</h1>" });
  });

  const homepage = await page.goto("/");
  expect(await homepage?.headerValue("content-security-policy")).not.toMatch(/connect-src[^;]*https:/);
  const pageResponse = page.waitForResponse(response => new URL(response.url()).pathname === SITE_CHECK_PATH && response.request().isNavigationRequest());
  await page.getByRole("link", { name: "Check your own deployed site" }).click();
  expect(await (await pageResponse).headerValue("content-security-policy")).toContain("connect-src 'self' https:");
  await expect(page).toHaveURL(new URL(SITE_CHECK_PATH, baseURL!).href);
  const address = page.getByRole("textbox", { name: "Website URL" });
  // A browser-restored field can have a value before React receives a change event.
  await address.evaluate((input: HTMLInputElement, value) => { input.value = value; }, origin);
  const check = page.getByRole("region", { name: "Check public pages" });
  await check.getByRole("button", { name: "Check website" }).click();
  await expect(check.getByRole("alert")).toContainText(`could not read the required ${SITE_CHECK_OPT_IN}: 1`);
  await expect(check.getByRole("link", { name: "See the required response headers" })).toHaveAttribute("href", "#browser-access");
  expect(requests).toEqual(["/sitemap.xml"]);
  optedIn = true;
  await check.getByRole("button", { name: "Check website" }).click();
  await expect(check.getByRole("region", { name: "Start here" })).toContainText("The HTML head has no page title.");
  fixed = true;
  await check.getByRole("button", { name: "Check again" }).click();
  await expect(check.getByRole("region", { name: "Changes since the previous check" })).toContainText("Title now present on /news.");
  expect(requests).toEqual(["/sitemap.xml", "/sitemap.xml", "/news", "/sitemap.xml", "/news"]);
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
  expect(overflow).toBeLessThanOrEqual(1);
});
