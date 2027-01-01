import { expect, test } from "@playwright/test";

test("opens local evidence and clears it when a replacement report is invalid", async ({ page }) => {
  await page.goto("/docs#local-route-check");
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
