import { randomUUID } from "node:crypto";
import { execFile } from "node:child_process";
import { createServer } from "node:http";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { promisify } from "node:util";
import { expect, test, type APIRequestContext } from "@playwright/test";

async function register(request: APIRequestContext) {
  const response = await request.post("/api/auth/session", { data: {
    action: "register", name: "Page evidence reviewer", email: `evidence-${randomUUID()}@veydris.test`, password: "StrongE2EAdmin!2026",
  } });
  expect(response.status()).toBe(200);
}

test("a workspace saves measured page evidence, rechecks a fix and keeps runs private", async ({ page, browser }) => {
  test.setTimeout(90_000);
  let title = "";
  let requests = 0;
  const server = createServer((request, response) => {
    expect(request.url).toBe("/release-notes");
    requests++;
    response.setHeader("Content-Type", "text/html; charset=utf-8");
    response.end(`<!doctype html><html lang="en"><head>${title}</head><body><h1>Release notes</h1></body></html>`);
  });
  await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (!address || typeof address === "string") throw Error("Fixture did not open.");
  const observe = async () => JSON.parse((await promisify(execFile)(process.execPath,
    ["scripts/check-page.mjs", String(address.port), "/release-notes"])).stdout);
  const url = "https://release.example.com/release-notes";
  try {
    await register(page.request);
    await page.goto("/dashboard");
    const onboard = page.getByRole("dialog").filter({ hasText: /Welcome to Veydris/i });
    await page.addLocatorHandler(onboard, async () => {
      await onboard.getByRole("button", { name: /Maybe Later|Close/i }).first().click();
    });
    const entry = page.getByRole("link", { name: "Open page checks" });
    await entry.click();
    await expect(page.getByText("Your first report will appear here")).toBeVisible();
    const first = await observe();
    const importFrom = async (evidence: unknown) => {
      await page.getByLabel("Website URL").fill(url);
      await page.getByLabel("Page evidence JSON").setInputFiles({
        name: "page.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(evidence)),
      });
      await page.getByRole("button", { name: "Save page check" }).click();
    };
    await importFrom(first);
    await expect(page.getByRole("heading", { name: "Add a page title" })).toBeVisible();
    const original = new URL(page.url()).searchParams.get("run");
    expect(original).toBeTruthy();
    title = "<title>Release notes | Fixture</title>";
    const second = await observe();
    await importFrom(second);
    await expect(page.getByRole("region", { name: "Recheck comparison" })).toContainText("Resolved");
    await page.reload({ waitUntil: "domcontentloaded" });
    await expect(page.getByRole("region", { name: "Recheck comparison" })).toContainText("Resolved");
    const latest = new URL(page.url()).searchParams.get("run");
    await page.getByRole("link", { name: "Open earlier run" }).click();
    await expect(page.getByRole("heading", { name: "Add a page title" })).toBeVisible();
    await page.goBack({ waitUntil: "domcontentloaded" });
    await expect(page.getByRole("region", { name: "Recheck comparison" })).toContainText("Resolved");
    const folder = await mkdtemp(join(tmpdir(), "veydris-traffic-e2e-"));
    try {
      const result = await promisify(execFile)(process.execPath,
        [resolve("scripts/traffic-smoke-local.mjs"), String(address.port), "/release-notes", "--confirm", "--expect", "Different body"],
        { cwd: folder }).catch(error => {
        if (error.code !== 1 || typeof error.stdout !== "string") throw error;
        return { stdout: error.stdout };
      });
      await page.getByText("Traffic test for this page", { exact: true }).click();
      await page.getByLabel("Local traffic JSON").setInputFiles({
        name: "traffic.json", mimeType: "application/json", buffer: Buffer.from(result.stdout),
      });
      const traffic = page.getByRole("region", { name: "Measured traffic result" });
      await expect(traffic).toContainText("Ended by mismatch.");
      await expect(traffic).toContainText("0/1 matched");
      await expect(traffic).toContainText("P95 requires 20 matched samples");
    } finally {
      await rm(folder, { recursive: true, force: true });
    }
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(
      await page.evaluate(() => innerWidth + 1),
    );

    const headers = { "Idempotency-Key": randomUUID(), Origin: new URL(page.url()).origin };
    const firstPost = await page.request.post("/api/page-checks", { headers, data: { url, evidence: second } });
    expect(firstPost.status()).toBe(201);
    const repeat = await page.request.post("/api/page-checks", { headers, data: { url, evidence: second } });
    expect(repeat.status()).toBe(200);
    expect(await repeat.json()).toEqual(await firstPost.json());
    const changed = await page.request.post("/api/page-checks", { headers, data: { url, evidence: first } });
    expect(changed.status()).toBe(409);
    const csrf = await page.request.post("/api/page-checks", {
      headers: { ...headers, Origin: "https://unrelated.example.com" }, data: { url, evidence: second },
    });
    expect(csrf.status()).toBe(403);
    const invalid = await page.request.post("/api/page-checks", {
      headers, data: { url: "https://127.0.0.1/release-notes", evidence: second },
    });
    expect(invalid.status()).toBe(400);

    const other = await browser.newContext({ baseURL: new URL(page.url()).origin });
    try {
      const denied = await other.request.get("/api/page-checks");
      expect(denied.status()).toBe(401);
      expect(denied.headers()["cache-control"]).toBe("private, no-store");
      await register(other.request);
      expect((await other.request.get(`/api/page-checks?run=${original}`)).status()).toBe(404);
      expect(await (await other.request.get("/api/page-checks")).json()).toMatchObject({ recent: [] });
    } finally {
      await other.close();
    }
    expect(requests).toBe(3);
    await page.goto(`/dashboard/page-checks?run=${randomUUID().replaceAll("-", "")}`);
    const recovery = page.getByRole("alert").filter({ hasText: "Open saved page checks" });
    await expect(recovery).toContainText("Page check not found.");
    await expect(page.getByRole("heading", { name: "/release-notes" })).toHaveCount(0);
    await recovery.getByRole("link", { name: "Open saved page checks" }).click();
    await expect(page.getByRole("heading", { name: "Saved page checks" })).toBeVisible();
    await expect(recovery).toHaveCount(0);
    await page.locator(`a[href="/dashboard/page-checks?run=${latest}"]`).click();
    await expect(page.getByRole("region", { name: "Recheck comparison" })).toContainText("Resolved");
  } finally {
    server.closeAllConnections();
    await new Promise<void>(resolve => server.close(() => resolve()));
  }
});
