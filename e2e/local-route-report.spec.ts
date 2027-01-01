import { expect, test } from "@playwright/test";

test("opens local evidence and clears it when a replacement report is invalid", async ({ page }) => {
  await page.goto("/docs#local-route-check");
  await expect(page.getByText("--canonical-origin https://your-site.example", { exact: true })).toBeVisible();
  await page.getByText("Open the result in Veydris", { exact: true }).click();
  const open = page.getByLabel("Open a local route report");
  await open.setInputFiles({
    name: "local-routes.json",
    mimeType: "application/json",
    buffer: Buffer.from(JSON.stringify({
      format: "veydris-local-routes-1",
      measuredAt: "2027-01-01T12:00:00.000Z",
      skipped: 2,
      remaining: 3,
      rows: [{ path: "/", status: 200, html: true }, { path: "/catalog", status: 429, html: false }],
    })),
  });
  const results = page.getByRole("region", { name: "Local route results" });
  await expect(results.getByText("1 of 2 checked routes returned HTML.")).toBeVisible();
  await expect(results.getByText(/^Start here.*Rate limited/)).toBeVisible();
  await expect(results.getByText(/Eligible routes unchecked: 3/)).toBeVisible();
  await results.getByText("See checked routes").click();
  await expect(results.getByRole("listitem").filter({ hasText: "/catalog" })).toContainText("429");

  await open.setInputFiles({ name: "wrong.json", mimeType: "application/json", buffer: Buffer.from("{}") });
  await expect(page.getByRole("alert").filter({ hasText: "Choose a local route report" })).toContainText("created with --json");
  await expect(results).toHaveCount(0);
});

test("compares HTTP regressions and clears the comparison when the main report changes", async ({ page }) => {
  await page.goto("/docs#local-route-check");
  await page.getByText("Open the result in Veydris", { exact: true }).click();
  const main = page.getByLabel("Open a local route report");
  const file = (day: string, status: number, includeBaselineOnly = false) => ({
    name: "local-routes.json",
    mimeType: "application/json",
    buffer: Buffer.from(JSON.stringify({
      format: "veydris-local-routes-1",
      measuredAt: `2027-01-${day}T12:00:00.000Z`,
      skipped: 0,
      remaining: 0,
      rows: [
        { path: "/catalog", status, html: status === 200 },
        ...(includeBaselineOnly ? [{ path: "/docs", status: 200, html: true }] : []),
      ],
    })),
  });
  await expect(main).toBeEnabled();
  await main.setInputFiles(file("02", 503));
  const results = page.getByRole("region", { name: "Local route results" });
  await results.getByText("Compare with an earlier run", { exact: true }).click();
  const earlier = page.getByLabel("Earlier report from the same app");
  await expect(earlier).toBeVisible();
  await expect(earlier).toBeEnabled();
  await earlier.setInputFiles(file("03", 200));
  await expect(page.getByRole("alert").filter({ hasText: "Choose a report from before" })).toBeVisible();

  await earlier.setInputFiles(file("01", 200, true));
  const comparison = page.getByRole("region", { name: "Route comparison" });
  await expect(comparison.getByText("1 regressed · 0 recovered · 1 with missing evidence")).toBeVisible();
  await expect(comparison.getByRole("listitem").filter({ hasText: "/docs" })).toContainText("missing evidence");

  await main.setInputFiles(file("04", 200));
  await expect(comparison).toHaveCount(0);
  await expect(page.getByText("1 of 1 checked routes returned HTML.")).toBeVisible();
});
