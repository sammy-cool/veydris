import { expect, test } from "@playwright/test";

test("a signed-out visitor can diagnose checkout and demand independently", async ({ page }) => {
  await page.goto("/docs/performance-evidence");
  const guide = page.getByRole("region", { name: "Checkout walkthrough" });
  await expect(guide.getByText("Sample misses the goal")).toBeVisible();
  await guide.getByLabel("Checkout version").selectOption("fixed");
  await expect(guide.getByText("Sample meets the goal")).toBeVisible();
  await guide.getByLabel("Shoppers per minute").selectOption("900");
  await expect(guide.getByText(/falls short by 30/)).toBeVisible();
  await guide.getByText("Automate a local comparison without a login").click();
  await expect(guide.getByText(/npm run regression:local/)).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});

test("a visitor measures a real page and reviews both phases without an account", async ({ page, baseURL }, info) => {
  const { execFile } = await import("node:child_process");
  const { promisify } = await import("node:util");
  const { readFile, readdir } = await import("node:fs/promises");
  const { resolve } = await import("node:path");
  const response = await page.goto("/docs/performance-evidence");
  const panel = page.getByRole("region", { name: "Local launch check" });
  const downloading = page.waitForEvent("download");
  await panel.getByRole("link", { name: /Download the Node/ }).click();
  const download = await downloading;
  const script = resolve("public/launch-check.mjs");
  expect(await readFile(await download.path(), "utf8")).toBe(await readFile(script, "utf8"));
  const directory = info.outputPath(".");
  await (await import("node:fs/promises")).mkdir(directory, { recursive: true });
  await promisify(execFile)(process.execPath, [script, new URL(baseURL!).port, "/docs/performance-evidence"], {cwd:directory});
  const report = (await readdir(directory)).find(file => /^launch-\d+\.json$/.test(file));
  expect(report).toBeTruthy();
  await panel.getByLabel("Local report").setInputFiles(resolve(directory, report!));
  const review = panel.getByRole("status");
  for (const n of [1,4]) await expect(review).toContainText(n + " at once · 20/20 successful");
  const buildRevision = await response?.headerValue("x-veydris-build-revision");
  await expect(review).toContainText(buildRevision
    ? `Reported build ${buildRevision.slice(0, 12)}`
    : "No sample reported a build revision.");
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});

test("public release review exports a failed journey even when HTTP is fast", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("link", {name:"Start a release review",exact:true}).click();
  await expect(page).toHaveURL(/\/review$/);
  await page.getByRole("link", { name: "Record a browser task" }).click();
  await expect(page).toHaveURL(/#browser-check$/);
  await expect(page.getByLabel("Task and expected result")).toBeInViewport();
  const links = page.getByRole("navigation", { name: "Review navigation" }).getByRole("link");
  await expect(links).toHaveCount(2);
  for (const link of await links.all()) {
    const bounds = await link.boundingBox();
    expect(bounds?.height).toBeGreaterThanOrEqual(44);
    expect(bounds?.width).toBeGreaterThanOrEqual(44);
  }
  await page.getByRole("button",{name:"Verify a change"}).click();
  const upload = async (name:string, time:number, mixed = false) => {
    const phases = [1,4].map(parallel => ({ parallel, samples:Array.from({length:20},()=>({status:200,ms:10})) }));
    if (mixed) Object.assign(phases[0].samples[0], { revision: "a".repeat(40) });
    if (mixed) Object.assign(phases[1].samples[0], { revision: "b".repeat(40) });
    await page.getByLabel(name, { exact: true }).setInputFiles({name:"launch-test.json",mimeType:"application/json",
      buffer:Buffer.from(JSON.stringify({format:"local-http-1",started:new Date(time).toISOString(),path:"/cart",phases}))});
  };
  await upload("Local report",2);
  await upload("Earlier report",1);
  await page.getByRole("checkbox").check();
  await page.getByLabel("Maximum P95 (ms)").fill("40");
  await page.getByLabel("Task and expected result").fill("Keep cart on checkout");
  await page.getByLabel("What actually happened").fill("Lost item");
  await page.getByLabel("Your browser check").selectOption("failed");
  await expect(page.getByRole("heading", { name: "Fix before proceeding" })).toBeVisible();
  expect(await page.evaluate(()=>document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  const downloading = page.waitForEvent("download");
  await page.getByRole("button",{name:/Download review/}).click();
  const download = await downloading;
  const { readFile } = await import("node:fs/promises");
  const data = JSON.parse(await readFile(await download.path(),"utf8"));
  expect(data.result.verdict).toBe("Fix before proceeding");
  expect(data.result.deltas).toEqual([0,0]);
  await page.getByText("Share in a pull request").click();
  const summary = page.getByLabel("Review Markdown", { exact: true });
  await expect(summary).toHaveValue(/Fix before proceeding/);
  await expect(summary).toHaveValue(/\| 4 \| 20\/20 \| 10 ms \| 10 ms \| 0 ms \|/);
  expect(await summary.inputValue()).not.toMatch(/Lost item|Keep cart on checkout|\/cart/);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await upload("Local report",3,true);
  await expect(page.getByRole("region", { name: "Local launch check" }).getByRole("status"))
    .toContainText("Samples reported different build revisions.");
  await expect(page.getByRole("heading", { name: "Evidence missing" })).toBeVisible();
  await expect(summary).toHaveValue(/Current run: Samples reported different build revisions\./);
  await expect(page.getByLabel("Your browser check")).toHaveValue("unknown");
});
