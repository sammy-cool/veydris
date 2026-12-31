// Node 24. Run against your own local test build. No credentials or remote destinations.
import { chromium, expect } from "@playwright/test";
import { readFileSync, statSync } from "node:fs";

function plan(args) {
  const [port, file] = args;
  if (args.length !== 2 || !/^[1-9]\d{3,4}$/.test(port) || Number(port) < 1024 || Number(port) > 65535)
    throw Error("Use node scripts/check-journey.mjs 3000 journey.json");
  const info = statSync(file);
  if (!info.isFile() || info.size > 16384) throw Error("Choose a regular JSON file up to 16 KiB.");
  const data = JSON.parse(readFileSync(file,"utf8"));
  if (typeof data.path !== "string" || !/^\/[a-zA-Z0-9/_-]{0,128}$/.test(data.path) ||
      data.path.includes("//") || !Array.isArray(data.steps) || !data.steps.length || data.steps.length > 12)
    throw Error("Provide a local path and 1 to 12 steps.");
  const steps = data.steps.map(step => {
    const keys = Object.keys(step);
    const action = keys[0];
    const text = step[action];
    if (keys.length !== 1 || !["see","button","link"].includes(action) || typeof text !== "string" ||
        !text.trim() || text.length > 160) throw Error("Each step needs one exact see, button or link label.");
    return {action, text};
  });
  if (steps.at(-1).action !== "see") throw Error("End with a visible text assertion.");
  return { origin:"http://127.0.0.1:" + port, path:data.path, steps };
}

async function check(browser, config, width) {
  const context = await browser.newContext({ viewport:{ width, height:800 }, serviceWorkers:"block" });
  const { origin, steps, path } = config;
  let step = 0;
  let issue = "Could not load the local route.";
  try {
    await context.route("**/*", async route => {
      const req = route.request();
      const allowed = new URL(req.url()).origin === origin && req.method() === "GET";
      if (!allowed) return route.abort();
      try {
        const response = await route.fetch({maxRedirects:0, timeout:8000});
        if (response.status() >= 300 && response.status() < 400) return route.abort();
        await route.fulfill({response});
      } catch {
        await route.abort().catch(() => {});
      }
    });
    await context.routeWebSocket(/.*/, socket => socket.close());
    const page = await context.newPage();
    page.setDefaultTimeout(5000);
    const response = await page.goto(origin + path, {waitUntil:"domcontentloaded",timeout:10000});
    if (!response?.ok() || page.url() !== origin + path) throw Error();
    for (const {action,text} of steps) {
      step++;
      issue = action === "see" ? "Expected unique visible text was missing or ambiguous." : "Control was unavailable or ambiguous.";
      if (action === "see") await expect(page.getByText(text,{exact:true})).toBeVisible({ timeout:5000 });
      else await page.getByRole(action,{name:text,exact:true}).click();
      if (new URL(page.url()).origin !== origin) throw Error();
    }
    issue = "Content extends beyond the viewport.";
    if (await page.evaluate(() => document.documentElement.scrollWidth > innerWidth)) throw Error();
    return {width, passed:true, steps:step};
  } catch {
    return {width, passed:false, step, issue};
  } finally {
    await context.close();
  }
}

let browser;
try {
  const config = plan(process.argv.slice(2));
  browser = await chromium.launch();
  const checks = [];
  for (const width of [1280, 320]) checks.push(await check(browser, config, width));
  const passed = checks.every(row => row.passed);
  console.log(JSON.stringify({scope:"Local browser journey", path:config.path, startedWithFreshContexts:true, checks, passed}, null, 2));
  if (!passed) process.exitCode = 1;
} catch (error) {
  console.error("Journey unavailable.", error.message.split("\n")[0]);
  process.exitCode = 2;
} finally {
  await browser?.close();
}
