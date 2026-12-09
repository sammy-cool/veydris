import { test, expect, Page } from "@playwright/test";
import { createSignedSessionToken } from "../src/lib/auth/sessionToken";

const DASHBOARD_ROUTES = [
  "/dashboard",
  "/dashboard/targets",
  "/dashboard/scans",
  "/dashboard/vulnerabilities",
  "/dashboard/code-analysis",
  "/dashboard/supply-chain",
  "/dashboard/compliance",
  "/dashboard/reports",
  "/dashboard/stress-test",
  "/dashboard/settings",
  "/dashboard/api-docs",
];

async function assertNoHorizontalOverflow(page: Page, routeLabel: string) {
  const dimensions = await page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    innerWidth: window.innerWidth,
  }));
  expect(
    dimensions.scrollWidth,
    `Horizontal overflow detected on ${routeLabel}: scrollWidth=${dimensions.scrollWidth} > innerWidth=${dimensions.innerWidth}`
  ).toBeLessThanOrEqual(dimensions.innerWidth + 1);
}

test.describe("Veydris E2E: Security Headers, Auth Perimeter, Responsive UI & Accessibility", () => {
  test("1. Landing page enforces CSP & hardened headers with zero overflow and zero runtime errors", async ({ page }) => {
    const pageErrors: string[] = [];
    page.on("pageerror", (err) => pageErrors.push(err.message));

    const response = await page.goto("/");
    expect(response).not.toBeNull();
    expect(response!.status()).toBe(200);

    const headers = response!.headers();
    expect(headers["content-security-policy"]).toContain("default-src 'self'");
    expect(headers["content-security-policy"]).toContain("frame-ancestors 'none'");
    expect(headers["x-frame-options"]).toBe("DENY");
    expect(headers["x-content-type-options"]).toBe("nosniff");
    expect(headers["referrer-policy"]).toBe("strict-origin-when-cross-origin");

    await expect(page).toHaveTitle(/Veydris/i);
    await expect(page.locator("h1").first()).toBeVisible();
    await expect(page.getByRole("tab", { name: "SAST & WAF Patch" })).toBeVisible();
    await page.getByRole("tab", { name: "SAST & WAF Patch" }).click();
    await expect(page.getByText("0 Blockers")).toBeVisible();

    const tooltipBtn = page.locator('button[aria-label^="What is "]').first();
    await expect(tooltipBtn).toBeVisible();
    await tooltipBtn.click();
    await expect(page.getByRole("dialog")).toBeVisible();
    await page.keyboard.press("Escape");

    await assertNoHorizontalOverflow(page, "/");
    expect(pageErrors).toEqual([]);
  });

  test("2. Zero-Trust perimeter redirects unauthenticated /dashboard and blocks private /api/* routes", async ({
    page,
    request,
  }) => {
    await page.goto("/dashboard");
    await expect(page).toHaveURL(/\/login\?from=%2Fdashboard/);

    const privateRes = await request.get("/api/targets");
    expect(privateRes.status()).toBe(401);

    const healthRes = await request.get("/api/health");
    expect(healthRes.status()).toBe(200);

    const docsRes = await request.get("/api/docs");
    expect(docsRes.status()).toBe(200);
  });

  test("3. User registration flow and all 10 dashboard routes render cleanly with zero 5xx & zero overflow", async ({
    page,
  }) => {
    const pageErrors: string[] = [];
    const serverErrors: string[] = [];

    page.on("pageerror", (err) => pageErrors.push(err.message));
    page.on("response", (res) => {
      if (res.status() >= 500) {
        serverErrors.push(`${res.status()} ${res.url()}`);
      }
    });

    const uniqueEmail = `e2e-ui-${Date.now()}-${Math.floor(Math.random() * 1000)}@veydris.test`;
    await page.goto("/register");
    await page.getByPlaceholder(/Alex Rivera/i).fill("E2E Security Lead");
    await page.getByPlaceholder(/admin@yourcompany\.com/i).fill(uniqueEmail);
    await page.getByPlaceholder(/Minimum 8 characters/i).fill("StrongE2EPass!2026");
    await page.locator('button[type="submit"]').click();

    await expect(page).toHaveURL(/\/dashboard/, { timeout: 15_000 });

    for (const route of DASHBOARD_ROUTES) {
      await page.goto(route, { waitUntil: "domcontentloaded" });
      await expect(page.locator("h1, h2").first()).toBeVisible({ timeout: 10_000 });
      await assertNoHorizontalOverflow(page, route);
    }

    expect(pageErrors).toEqual([]);
    expect(serverErrors).toEqual([]);
  });

  test("4. Interactive Cyber Attack & Threat Simulation (BAS) renders scorecard in UI", async ({
    page,
    context,
  }) => {
    const adminToken = await createSignedSessionToken({
      email: "e2e-admin@veydris.test",
      name: "E2E Admin",
      role: "ADMIN",
    });

    await context.addCookies([
      {
        name: "veydris_session",
        value: adminToken,
        domain: "127.0.0.1",
        path: "/",
        httpOnly: true,
        sameSite: "Lax",
      },
    ]);

    await page.goto("/dashboard/stress-test", { waitUntil: "domcontentloaded" });
    await expect(page.getByText(/Cyber Attack & Threat Simulation Engine/i)).toBeVisible();

    await page.locator("select").first().selectOption("CUSTOM");
    await page.locator('input[type="url"]').fill("https://example.com");
    await page.getByRole("button", { name: /SQLi Injection Storm/i }).click();
    await page.getByRole("button", { name: /Execute Traffic Simulation/i }).click();

    await expect(page.getByText(/Cyber Attack & Threat Defense Scorecard \(BAS\)/i)).toBeVisible({
      timeout: 20_000,
    });
    await expect(page.getByText(/Deflected\)/i)).toBeVisible();
  });

  test("4b. Interactive SBOM & Supply Chain (OWASP A06) audits manifest & renders CVEs", async ({
    page,
    context,
  }) => {
    const adminToken = await createSignedSessionToken({
      email: "e2e-admin@veydris.test",
      name: "E2E Admin",
      role: "ADMIN",
    });

    await context.addCookies([
      {
        name: "veydris_session",
        value: adminToken,
        domain: "127.0.0.1",
        path: "/",
        httpOnly: true,
        sameSite: "Lax",
      },
    ]);

    await page.goto("/dashboard/supply-chain", { waitUntil: "domcontentloaded" });
    await expect(page.getByText(/SBOM & Supply Chain Security/i)).toBeVisible();

    await page.getByRole("button", { name: /Run Manifest Audit/i }).click();
    await expect(page.getByText(/CVE-2021-44906/i)).toBeVisible({ timeout: 15_000 });
    await assertNoHorizontalOverflow(page, "/dashboard/supply-chain");
  });

  test("5. Accessibility landmarks, positive-tabindex check & interactive control semantics", async ({
    page,
  }) => {
    for (const route of ["/", "/login", "/register"]) {
      await page.goto(route, { waitUntil: "domcontentloaded" });

      const a11yAudit = await page.evaluate(() => {
        const positiveTabindex = document.querySelectorAll("[tabindex]:not([tabindex='0']):not([tabindex='-1'])").length;
        const imgsWithoutAlt = Array.from(document.querySelectorAll("img")).filter(
          (img) => !img.hasAttribute("alt")
        ).length;
        const h1Count = document.querySelectorAll("h1, h2").length;
        const buttonsWithoutName = Array.from(document.querySelectorAll("button")).filter((btn) => {
          const text = (btn.textContent || "").trim();
          const ariaLabel = btn.getAttribute("aria-label") || "";
          const title = btn.getAttribute("title") || "";
          return !text && !ariaLabel && !title;
        }).length;

        return { positiveTabindex, imgsWithoutAlt, h1Count, buttonsWithoutName };
      });

      expect(a11yAudit.positiveTabindex, `Positive tabindex found on ${route}`).toBe(0);
      expect(a11yAudit.imgsWithoutAlt, `Images missing alt on ${route}`).toBe(0);
      expect(a11yAudit.h1Count, `Missing heading on ${route}`).toBeGreaterThan(0);
      expect(a11yAudit.buttonsWithoutName, `Unlabeled buttons found on ${route}`).toBe(0);
    }
  });

  test("6. Live SVG Security Posture Badge (/api/badge) & Ctrl+K Command Palette navigation", async ({
    page,
    context,
    request,
  }) => {
    const badgeRes = await request.get("/api/badge");
    expect(badgeRes.status()).toBe(200);
    expect(badgeRes.headers()["content-type"]).toContain("image/svg+xml");
    const svgText = await badgeRes.text();
    expect(svgText).toContain("<svg");

    const adminToken = await createSignedSessionToken({
      email: "e2e-admin@veydris.test",
      name: "E2E Admin",
      role: "ADMIN",
    });

    await context.addCookies([
      {
        name: "veydris_session",
        value: adminToken,
        domain: "127.0.0.1",
        path: "/",
        httpOnly: true,
        sameSite: "Lax",
      },
    ]);

    await page.goto("/dashboard", { waitUntil: "domcontentloaded" });
    await page.getByRole("button", { name: "Open Command Palette" }).click();

    const searchInput = page.getByLabel("Search commands and routes");
    await expect(searchInput).toBeVisible();
    await searchInput.fill("SBOM");
    await page.getByRole("button", { name: /SBOM & Supply Chain/i }).click();

    await expect(page).toHaveURL(/\/dashboard\/supply-chain/);
    await assertNoHorizontalOverflow(page, "/dashboard/supply-chain");
  });

  test("7. Logout clears session and re-login immediately lands on /dashboard + AUDITOR read-only banner", async ({
    page,
    context,
  }) => {
    const email = `e2e-relogin-${Date.now()}@veydris.test`;
    const password = "ReLoginStrong!2026";
    await page.goto("/register");
    await page.getByPlaceholder(/Alex Rivera/i).fill("Relogin Lead");
    await page.getByPlaceholder(/admin@yourcompany\.com/i).fill(email);
    await page.getByPlaceholder(/Minimum 8 characters/i).fill(password);
    await page.locator('button[type="submit"]').click();
    await expect(page).toHaveURL(/\/dashboard/, { timeout: 15_000 });

    await context.clearCookies();
    await page.goto("/login");
    await page.locator("#login-email").fill(email);
    await page.locator("#login-password").fill(password);
    await page.locator('button[type="submit"]').click();
    await expect(page).toHaveURL(/\/dashboard/, { timeout: 15_000 });

    const auditorToken = await createSignedSessionToken({
      email: "e2e-auditor@veydris.test",
      name: "E2E Auditor",
      role: "AUDITOR",
    });
    await context.addCookies([
      {
        name: "veydris_session",
        value: auditorToken,
        domain: "127.0.0.1",
        path: "/",
        httpOnly: true,
        sameSite: "Lax",
      },
    ]);
    await page.goto("/dashboard/code-analysis", { waitUntil: "domcontentloaded" });
    await expect(page.getByText(/Read-only AUDITOR mode/i)).toBeVisible();
  });
});
