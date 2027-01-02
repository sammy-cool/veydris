import { expect, test } from "@playwright/test";
import { SITE_CHECK_PATH } from "../src/config/site-check.mjs";

const widths = [320, 360, 375, 390, 412, 430, 480, 768, 820, 1024, 1280, 1366, 1440, 1536, 1920, 2560];
const routes = [
  "/", "/review", "/docs", "/docs/self-hosting", "/docs/performance-evidence",
  "/docs/security-scanning", "/login", "/register", "/reset-password", SITE_CHECK_PATH,
];

for (const route of routes) {
  test(`public content reflows across viewport widths on ${route}`, async ({ page, isMobile }) => {
    test.skip(isMobile, "The desktop context sweeps all viewport widths. Mobile interaction is covered separately.");
    const response = await page.goto(route);
    expect(response?.status()).toBe(200);
    await expect(page.getByRole("main")).toBeVisible();
    await expect.poll(() => page.evaluate(() => getComputedStyle(document.body).getPropertyValue("--background").trim()))
      .toMatch(/\S/);
    await page.evaluate(() => document.fonts.ready.then(() => undefined));

    for (const viewport of [...widths.map(width => ({ width, height: 900 })), { width: 640, height: 320 }]) {
      await page.setViewportSize(viewport);
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
      expect(overflow, `${viewport.width}×${viewport.height}`).toBeLessThanOrEqual(1);
    }
  });
}
