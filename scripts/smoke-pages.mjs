// Read-only browser checks against the product pages present in this checkout.
import assert from "node:assert/strict";
import { globSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { chromium } from "@playwright/test";

const origin = new URL(process.argv[2] || "https://veydris.onrender.com");
if (origin.protocol !== "https:" || origin.href !== origin.origin + "/") {
  throw new Error("Supply an HTTPS origin without a path or credentials.");
}
const app = fileURLToPath(new URL("../src/app/", import.meta.url));
const paths = globSync("**/page.tsx", { cwd: app })
  .map(file => "/" + file.replaceAll("\\", "/").replace(/(?:^|\/)page\.tsx$/, "")).sort();
const browser = await chromium.launch();
let failures = 0;
try {
  for (const width of [320, 1280]) {
    const context = await browser.newContext({
      viewport: { width, height: 800 }, baseURL: origin.href, serviceWorkers: "block",
    });
    await context.route("**/*", route => {
      const req = route.request();
      return ["GET", "HEAD"].includes(req.method()) && new URL(req.url()).origin === origin.origin
        ? route.continue() : route.abort();
    });
    for (const path of paths) {
      const page = await context.newPage();
      const errors = [];
      page.on("pageerror", error => errors.push(error.message));
      try {
        const response = await page.goto(path, { waitUntil: "load", timeout: 45_000 });
        assert.equal(response?.status(), 200, "page HTTP status");
        const final = new URL(page.url());
        if (path.startsWith("/dashboard")) {
          assert.equal(final.pathname, "/login", "workspace sign-in");
          assert.equal(final.searchParams.get("from"), path, "return destination");
        } else {
          assert.equal(final.pathname, path, "public destination");
        }
        await page.locator("main").first().waitFor({ timeout: 8000 });
        await page.evaluate(() => document.fonts.ready);
        const size = await page.evaluate(() => [document.documentElement.scrollWidth, innerWidth]);
        assert.ok(size[0] <= size[1] + 1, `horizontal overflow: ${size.join(" > ")}`);
        assert.deepEqual(errors, [], "uncaught page errors");
        console.log(`PASS ${width}px ${path} → ${final.pathname}`);
      } catch (error) {
        failures++;
        console.error(`FAIL ${width}px ${path}: ${error.message}`);
      } finally {
        await page.close();
      }
    }
    await context.close();
  }
} finally {
  await browser.close();
}
process.exitCode = Number(failures > 0);
