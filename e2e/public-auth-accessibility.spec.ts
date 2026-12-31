import { expect, test, type Page } from "@playwright/test";

const email = "remembered@example.test";
const longEmail = `${"a".repeat(64)}@example.test`;

async function expectUsableControls(page: Page) {
  const undersized = await page.getByRole("main").locator("input, a, button").evaluateAll((controls) =>
    controls.flatMap((control) => {
      const { width, height } = control.getBoundingClientRect();
      return width < 44 || height < 44 ? [{ control: control.id || control.textContent, width, height }] : [];
    })
  );
  expect(undersized).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(
    await page.evaluate(() => window.innerWidth + 1)
  );
}

test.beforeEach(async ({ page }) => {
  await page.addInitScript((value) => localStorage.setItem("veydris_last_email", value), email);
});

test("remembered sign-in and second factor keep usable targets and keyboard focus", async ({ page }) => {
  await page.route("**/api/auth/session?bootstrap=1", (route) =>
    route.fulfill({ json: { setupRequired: true } }));
  await page.route("**/api/auth/session", (route) => route.fulfill({ json: { requires2fa: true } }));
  await page.goto("/login");
  await expect(page.getByText("First-Run Setup Required")).toBeVisible();
  await expectUsableControls(page);
  const switchAccount = page.getByRole("button", { name: "Switch account" });
  await switchAccount.focus();
  await switchAccount.press("Enter");
  const emailInput = page.getByLabel("Work Email Address");
  await expect(emailInput).toBeFocused();
  await emailInput.fill(email);
  await page.getByLabel("Password", { exact: true }).fill("fixture-password");
  await page.getByRole("button", { name: "Sign In to Dashboard" }).click();
  const code = page.getByLabel("Authenticator Code or Backup Recovery Code");
  await expect(code).toBeFocused();
  await expect(code).toHaveAccessibleDescription(/unused 8-character backup code/);
  await expectUsableControls(page);
  await page.getByRole("button", { name: /Use a different account/ }).press("Enter");
  await expect(emailInput).toBeFocused();
});

test("registration actions work at the viewport size and return focus after clearing saved details", async ({ page }) => {
  await page.route("**/api/auth/session?bootstrap=1", (route) =>
    route.fulfill({ json: { setupRequired: true } }));
  await page.goto("/register");
  const changeEmail = page.getByRole("button", { name: "Use new email" });
  await expect(changeEmail).toBeVisible();
  await expectUsableControls(page);
  await changeEmail.press("Enter");
  await expect(page.getByLabel("Your Full Name")).toBeFocused();
});

test("invite-only instructions fit within the panel", async ({ page }) => {
  await page.route("**/api/auth/session?bootstrap=1", (route) =>
    route.fulfill({ json: { setupRequired: false, publicRegistrationEnabled: false } }));
  await page.goto("/register");
  const instructions = page.getByText(/This deployment already has an administrator/);
  await expect(instructions).toBeVisible();
  expect(await instructions.evaluate((p) => p.scrollWidth - p.clientWidth)).toBeLessThanOrEqual(1);
  await expectUsableControls(page);
});

test("recovery keeps long account identifiers readable and identifies both new-password fields", async ({ page }) => {
  await page.route("**/api/auth/recovery?token=fixture", (route) => route.fulfill({
    json: { valid: true, email: longEmail, role: "OPERATOR", purpose: "RESET" },
  }));
  await page.goto("/reset-password?token=fixture");
  const account = page.getByText(longEmail, { exact: true });
  await expect(account).toBeVisible();
  expect(await account.evaluate((el) => {
    const panel = el.closest("p")!.getBoundingClientRect();
    return Array.from(el.getClientRects()).every((rect) => rect.right <= panel.right + 1);
  })).toBe(true);
  await expectUsableControls(page);
  for (const label of ["New Master Password", "Confirm Password"]) {
    await expect(page.getByLabel(label)).toHaveAttribute("autocomplete", "new-password");
  }
});
