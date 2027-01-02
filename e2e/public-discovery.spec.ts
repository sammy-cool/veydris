import { expect, test } from "@playwright/test";
import { BRAND } from "../src/config/brand";

const publicPages = [
  { path: "/", title: /Open-source Website Release Checks/i },
  { path: "/docs", title: /Veydris Documentation/i },
  { path: "/docs/self-hosting", title: /Self-host Veydris/i },
  { path: "/docs/security-scanning", title: /SAST, SBOM & sample DAST guide/i },
  { path: "/docs/performance-evidence", title: /Launch readiness & performance evidence/i },
  { path: "/review", title: /Free Release Review/i },
];

test("the landing page explains the current release workflow and offers the available account action", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(BRAND.motto.join(" "));
  await expect(page.getByRole("link", { name: "Get started free", exact: true })).toHaveAttribute("href", "/register");
  await expect(page.getByText(/Hosted scanning and traffic tests are paused/).first()).toBeVisible();
  await expect(page.getByRole("link", { name: "View a sample report" })).toHaveCount(0);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(
    await page.evaluate(() => window.innerWidth + 1),
  );
  await page.screenshot({ path: test.info().outputPath("landing.png") });
});

test("published sitemap and rendered pages agree on canonical public URLs", async ({ page, request }) => {
  const sitemap = await request.get("/sitemap.xml");
  await expect(sitemap).toBeOK();
  const xml = await sitemap.text();
  const expectedUrls = publicPages.map(({ path }) => new URL(path, BRAND.productionUrl).href);
  const sitemapUrls = [...xml.matchAll(/<loc>([^<]+)<\/loc>/g)].map(([, url]) => url);
  expect(sitemapUrls.sort()).toEqual(expectedUrls.sort());

  const descriptions = new Set<string>();
  for (const { path, title } of publicPages) {
    const response = await page.goto(path);
    expect(response?.status(), path).toBe(200);
    await expect(page).toHaveTitle(title);
    await expect(page.locator("main h1")).toBeVisible();
    const canonical = await page.locator('link[rel="canonical"]').getAttribute("href");
    expect(new URL(canonical ?? "").href).toBe(new URL(path, BRAND.productionUrl).href);
    const description = page.locator('meta[name="description"]');
    await expect(description).toHaveAttribute("content", /\S/);
    descriptions.add((await description.getAttribute("content"))!);
    await expect(page.locator('meta[name="robots"][content*="noindex"]')).toHaveCount(0);
    await expect(page.locator('meta[property="og:image"]')).toHaveAttribute(
      "content", new URL("/opengraph-image", BRAND.productionUrl).href,
    );
    await expect(page.locator('meta[name="twitter:image"]')).toHaveAttribute(
      "content", new URL("/twitter-image", BRAND.productionUrl).href,
    );
  }
  expect(descriptions.size).toBe(publicPages.length);
});

test("a signed-out docs visitor can open the local release review", async ({ page }) => {
  await page.goto("/docs");
  await page.getByRole("link", { name: "Start a local release review" }).click();
  await expect(page).toHaveURL(/\/review$/);
  await expect(page.getByLabel("Local report")).toBeVisible();
  await expect(page.getByLabel("Your browser check")).toBeVisible();
});

test("homepage publishes structured data and usable social images while auth pages keep noindex", async ({ page, request }) => {
  await page.goto("/");
  const jsonLd = await page.locator('script[type="application/ld+json"]').textContent();
  const structured = JSON.parse(jsonLd ?? "");
  expect(structured["@graph"]).toEqual(expect.arrayContaining([
    expect.objectContaining({ "@type": "WebSite", url: new URL("/", BRAND.productionUrl).href }),
    expect.objectContaining({ "@type": "SoftwareApplication", name: BRAND.name, applicationCategory: "DeveloperApplication" }),
  ]));
  const manifest = await request.get("/manifest.webmanifest");
  await expect(manifest).toBeOK();
  expect(await manifest.json()).toMatchObject({ name: BRAND.name, icons: [{ src: BRAND.logoPath }] });

  for (const selector of ['meta[property="og:image"]', 'meta[name="twitter:image"]']) {
    const imageMeta = page.locator(selector);
    await expect(imageMeta).toHaveAttribute("content", /^https?:\/\//);
    const imageUrl = new URL((await imageMeta.getAttribute("content"))!);
    expect(imageUrl.origin).toBe(new URL(BRAND.productionUrl).origin);

    // Fetch the production asset path from the local build under test.
    const image = await request.get(imageUrl.pathname + imageUrl.search);
    await expect(image).toBeOK();
    expect(image.headers()["content-type"]).toContain("image/png");
    expect(image.headers()["cache-control"]).toContain("max-age=86400");
    const png = await image.body();
    if (imageUrl.pathname === "/opengraph-image") {
      const { mkdir, writeFile } = await import("node:fs/promises");
      const folder = test.info().outputDir;
      await mkdir(folder, { recursive: true });
      await writeFile(test.info().outputPath("social.png"), png);
    }
    expect(png.subarray(0, 8).toString("hex")).toBe("89504e470d0a1a0a");
    expect([png.readUInt32BE(16), png.readUInt32BE(20)]).toEqual([1200, 630]);
  }

  for (const path of ["/login", "/register", "/reset-password"]) {
    await page.goto(path);
    await expect(page.locator('meta[name="robots"]')).toHaveAttribute("content", /\bnoindex\b/);
    await expect(page.locator('link[rel="canonical"]')).toHaveAttribute("href", new URL(path, BRAND.productionUrl).href);
  }
});
