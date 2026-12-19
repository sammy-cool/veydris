import { test, expect, type Page, type Route } from "@playwright/test";
import type { TargetDto } from "../src/types";

const savedTarget: TargetDto = {
  id: "saved-target", name: "Saved target", url: "https://saved-target.test",
  environment: "staging", securityScore: 80, sslStatus: "None",
  lastScannedAt: null, createdAt: "2026-01-01T00:00:00.000Z",
};

async function signInForScanUi(page: Page, label: string) {
  const response = await page.request.post("/api/auth/session", {
    data: {
      action: "register", name: "Scan workflow reviewer",
      email: `e2e-scan-${label}-${Date.now()}-${Math.floor(Math.random() * 10000)}@veydris.test`,
      password: "ScanWorkflow!2026",
    },
  });
  expect(response.status()).toBe(200);
  await page.route("**/api/health", (route) => route.fulfill({ json: { engines: {} } }));
  await page.route("**/api/scans", (route) => route.fulfill({ json: [] }));
}

test("custom scan destination survives a workspace update and interrupted logs remain available", async ({ page }) => {
  await signInForScanUi(page, "custom");
  const pendingEvents: Route[] = [];
  let refreshed = false;
  let submitted: Record<string, unknown> | undefined;
  await page.route("**/api/events", (route) => { pendingEvents.push(route); });
  await page.route("**/api/targets", (route) => route.fulfill({
    json: [{ ...savedTarget, name: refreshed ? "Refreshed target" : savedTarget.name }],
  }));
  await page.route("**/api/scans/stream", async (route) => {
    submitted = route.request().postDataJSON();
    // Always intercept the request; this browser regression never probes a host.
    await route.fulfill({
      contentType: "text/event-stream",
      body: 'data: {"type":"LOG","message":"Headers inspected before connection closed","progress":20}\n\n',
    });
  });

  await page.goto("/dashboard/scans");
  await expect(page.getByText("Live scans paused", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "New Scan", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Run security simulation" });
  const target = dialog.getByLabel("Monitored Target");
  await target.selectOption("");
  await dialog.getByLabel("Custom Target URL").fill("https://authorized-custom.test");
  await expect(dialog.getByText("Simulation mode", { exact: true })).toBeVisible();
  await expect(dialog.getByText(/Live network audits are paused/)).toBeVisible();

  await expect.poll(() => pendingEvents.length).toBeGreaterThan(0);
  refreshed = true;
  await Promise.all(pendingEvents.splice(0).map((route) => route.fulfill({
    contentType: "text/event-stream",
    body: 'event: target_updated\ndata: {"type":"TARGET_UPDATED"}\n\n',
  })));
  // Seeing the new option proves that React has applied the refreshed response.
  await expect(target.getByRole("option", { name: /Refreshed target/ })).toBeAttached();
  await expect(target).toHaveValue("");
  await expect(dialog.getByLabel("Custom Target URL")).toHaveValue("https://authorized-custom.test");
  await dialog.getByRole("button", { name: "Start simulation" }).click();

  const interruptionAlert = page.getByRole("main").getByRole("alert").filter({
    hasText: "The scan connection ended before completion.",
  });
  await expect(interruptionAlert).toBeVisible();
  await expect(interruptionAlert).toContainText(
    "Refresh scan history to check the run before starting another scan."
  );
  await expect(page.getByText("Scan stream interrupted", { exact: true })).toBeVisible();
  await expect(page.getByText("Headers inspected before connection closed", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Copy Logs" })).toBeVisible();
  expect(submitted).toMatchObject({ targetUrl: "https://authorized-custom.test", mockMode: true });
  expect(submitted?.targetId).toBeUndefined();
});

test("Escape dismisses the command palette without discarding an underlying scan form", async ({ page }) => {
  await signInForScanUi(page, "dialog");
  await page.route("**/api/targets", (route) => route.fulfill({ json: [savedTarget] }));
  await page.goto("/dashboard/scans");
  await page.getByRole("button", { name: "New Scan", exact: true }).click();
  const form = page.getByRole("dialog", { name: "Run security simulation" });
  await form.getByLabel("Monitored Target").selectOption("");
  const customUrl = form.getByLabel("Custom Target URL");
  await customUrl.fill("https://saved-draft.test");

  await page.keyboard.press("ControlOrMeta+k");
  const palette = page.getByRole("dialog", { name: "Quick Command Palette" });
  await expect(palette).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(palette).toBeHidden();
  await expect(form).toBeVisible();
  await expect(customUrl).toHaveValue("https://saved-draft.test");
  await expect(customUrl).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(form).toBeHidden();
});
