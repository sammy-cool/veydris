import { test, expect, Page } from "@playwright/test";

async function registerAndAuthenticateWorkspaceAdmin(page: Page, label: string) {
  const email = `e2e-${label}-${Date.now()}-${Math.floor(Math.random() * 10000)}@veydris.test`;
  const password = "StrongE2EAdmin!2026";
  const res = await page.request.post("/api/auth/session", {
    data: {
      action: "register",
      name: `E2E ${label}`,
      email,
      password,
    },
  });
  expect(res.status(), `Failed to register E2E admin for ${label}`).toBe(200);
  return { email, password };
}

async function dismissOnboardingIfShown(page: Page) {
  const onboard = page.getByRole("dialog").filter({ hasText: /Welcome to Veydris/i });
  try {
    await onboard.waitFor({ state: "visible", timeout: 2500 });
    await onboard.getByRole("button", { name: /Maybe Later|Close/i }).first().click();
    await expect(onboard).toBeHidden();
  } catch {
    // Onboarding did not appear (e.g. already dismissed or non-empty workspace)
  }
}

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
    await expect(page.getByRole("tab", { name: "Source analysis" })).toBeVisible();
    await page.getByRole("tab", { name: "Source analysis" }).click();
    await expect(page.getByRole("tabpanel")).toContainText("Local rule matches");
    await page.keyboard.press("ArrowRight");
    await expect(page.getByRole("tab", { name: "Dependency review" })).toBeFocused();
    await expect(page.getByRole("tabpanel")).toContainText("Explicit opt-in");
    await page.keyboard.press("Home");
    await expect(page.getByRole("tab", { name: "Asset & scan review" })).toBeFocused();
    await expect(page.getByRole("tabpanel")).toContainText("Paused");

    const tooltipBtn = page.locator('button[aria-label^="What is "]').first();
    await expect(tooltipBtn).toBeVisible();
    await tooltipBtn.click();
    await expect(page.getByRole("dialog")).toBeVisible();
    await page.keyboard.press("Escape");

    await assertNoHorizontalOverflow(page, "/");
    expect(pageErrors).toEqual([]);
  });

  test("Public navigation supports keyboard access and valid link controls", async ({ page }) => {
    await page.goto("/");
    // Wait for streamed landing content before sending a raw keyboard event.
    await expect(page.getByRole("main")).toBeVisible();
    await page.keyboard.press("Tab");
    const skip = page.getByRole("link", { name: "Skip to main content", exact: true });
    await expect(skip).toBeFocused();
    await page.keyboard.press("Enter");
    await expect(page.locator("#main-content")).toBeFocused();

    const nav = page.getByRole("navigation", { name: "Primary site navigation" });
    await expect(nav.locator("a button")).toHaveCount(0);
    const toggle = nav.getByRole("button", { name: "Toggle navigation menu" });
    if (await toggle.isVisible()) {
      await toggle.click();
      await expect(toggle).toHaveAttribute("aria-expanded", "true");
      await expect(nav.getByRole("link", { name: /^Sign in$/i })).toBeVisible();
      await page.keyboard.press("Escape");
      await expect(toggle).toHaveAttribute("aria-expanded", "false");
      await expect(toggle).toBeFocused();
    } else {
      await expect(nav.getByRole("link", { name: /^Sign in$/i })).toBeVisible();
    }
    await assertNoHorizontalOverflow(page, "/");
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

  test("3. User registration flow and all 11 dashboard routes render cleanly with zero 5xx & zero overflow", async ({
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

    await dismissOnboardingIfShown(page);
    for (const route of DASHBOARD_ROUTES) {
      await page.goto(route, { waitUntil: "domcontentloaded" });
      await expect(page.locator("h1, h2").first()).toBeVisible({ timeout: 10_000 });
      const guide = page.locator("details").filter({ hasText: "Check the result" }).first();
      const trigger = guide.locator("summary").first();
      await trigger.focus();
      await trigger.press("Enter");
      await expect(guide.getByText("Start here", { exact: true })).toBeVisible();
      await expect(guide.getByRole("link")).toHaveAttribute("href", route === "/dashboard" ? "/dashboard/review" : /^\/(dashboard|docs)\//);
      await assertNoHorizontalOverflow(page, route);
      await trigger.press("Enter");
      await expect(guide.getByRole("link")).toBeHidden();
    }

    expect(pageErrors).toEqual([]);
    expect(serverErrors).toEqual([]);
  });

  test("4. Interactive Cyber Attack & Threat Simulation (BAS) renders scorecard in UI", async ({
    page,
  }) => {
    await registerAndAuthenticateWorkspaceAdmin(page, "bas");

    await page.goto("/dashboard/stress-test", { waitUntil: "domcontentloaded" });
    await expect(page.getByRole("heading", { name: /Launch readiness & page speed/i })).toBeVisible();

    // Never let a UI regression turn this test into an external load test.
    await page.route("**/api/stress-test", async (route) => {
      const payload = route.request().postDataJSON() as { mockMode?: boolean } | null;
      if (payload?.mockMode !== true) {
        await route.abort("blockedbyclient");
        return;
      }
      await route.continue();
    });

    await page.getByText("Optional: offline threat-model demonstration", { exact: true }).click();
    await page.locator("#stress-target-select").selectOption("CUSTOM");
    await page.locator('input[type="url"]').fill("https://simulation.veydris.test");
    await expect(page.getByText(/Illustrative offline simulation — model values only/i)).toBeVisible();
    await page.getByRole("button", { name: /SQLi Injection Storm/i }).click();
    const simulationRequest = page.waitForRequest((request) =>
      new URL(request.url()).pathname === "/api/stress-test" && request.method() === "POST"
    );
    await page.getByRole("button", { name: /Run offline model/i }).click();
    expect((await simulationRequest).postDataJSON()).toMatchObject({
      targetUrl: "https://simulation.veydris.test",
      mockMode: true,
    });

    await expect(page.getByText(/Cyber Attack & Threat Defense Scorecard \(BAS\)/i)).toBeVisible({
      timeout: 20_000,
    });
    await expect(page.getByText(/Deflected\)/i)).toBeVisible();
  });

  test("Performance review requires renewed acknowledgement after input changes", async ({ page }) => {
    await registerAndAuthenticateWorkspaceAdmin(page, "performance-review");
    await page.goto("/dashboard/stress-test");
    const assumptions = page.getByRole("region", { name: "Demand assumptions" });
    const manual = page.getByRole("region", { name: "Measured observations" });
    const decision = page.getByRole("region", { name: "Readiness decision" });
    await expect(assumptions).toBeVisible();
    await expect(page.getByRole("button", { name: /Run offline model/i })).toBeHidden();
    await assumptions.getByLabel(/Peak visits/).fill("600");
    await assumptions.getByLabel(/In-scope requests/).fill("4");
    await assumptions.getByLabel(/Required observation/).fill("60");
    await manual.getByLabel(/Evidence reference/).fill("Synthetic test fixture / staging");
    await manual.getByLabel(/Observed duration/).fill("60");
    await manual.getByLabel(/Completed request attempts/).fill("3600");
    await manual.getByLabel(/Failed attempts/).fill("0");
    await manual.getByLabel(/Reported P95/).fill("350");
    await manual.getByRole("radio", { name: "No, checked the report" }).check();
    const acknowledgement = manual.getByRole("checkbox", { name: /I reviewed the workload/ });
    await acknowledgement.check();
    await expect(decision.getByText("Evidence incomplete", { exact: true })).toBeVisible();
    await manual.getByLabel(/Application-level checks/).selectOption("passed");
    await expect(acknowledgement).not.toBeChecked();
    await acknowledgement.check();
    await expect(decision.getByText("Criteria met for this observation", { exact: true })).toBeVisible();
    await assumptions.getByLabel(/P95 latency limit/).fill("400");
    await expect(acknowledgement).not.toBeChecked();
    await expect(decision.getByText("Evidence incomplete", { exact: true })).toBeVisible();
  });

  test("4b. Interactive SBOM & Supply Chain (OWASP A06) audits manifest & renders CVEs", async ({
    page,
  }) => {
    await registerAndAuthenticateWorkspaceAdmin(page, "sbom");

    await page.goto("/dashboard/supply-chain", { waitUntil: "domcontentloaded" });
    await expect(page.getByText(/SBOM & Supply Chain Security/i)).toBeVisible();

    await expect(page.getByLabel("Custom package.json manifest")).toHaveValue("");
    await page.getByRole("button", { name: "Load sample manifest" }).click();
    await page.getByRole("button", { name: /Run Manifest Audit/i }).click();
    await expect(page.getByText(/Practice manifest. No live lookup/)).toBeVisible();
    await expect(page.getByRole("button", { name: /Export versioned components/ })).toBeDisabled();
    await expect(page.getByText(/CVE-2021-44906/i)).toBeVisible({ timeout: 15_000 });
    await assertNoHorizontalOverflow(page, "/dashboard/supply-chain");
  });

  test("5. Accessibility landmarks, positive-tabindex check & interactive control semantics", async ({
    page,
  }) => {
    for (const route of ["/", "/login", "/register"]) {
      await page.goto(route, { waitUntil: "domcontentloaded" });
      await expect(page.getByRole("main")).toBeVisible();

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
    request,
  }) => {
    const badgeRes = await request.get("/api/badge");
    expect(badgeRes.status()).toBe(200);
    expect(badgeRes.headers()["content-type"]).toContain("image/svg+xml");
    const svgText = await badgeRes.text();
    expect(svgText).toContain("<svg");

    await registerAndAuthenticateWorkspaceAdmin(page, "cmd");

    await page.goto("/dashboard", { waitUntil: "domcontentloaded" });
    await dismissOnboardingIfShown(page);
    await page.getByRole("button", { name: "Open Command Palette" }).click();

    const searchInput = page.getByLabel("Search commands and routes");
    await expect(searchInput).toBeVisible();
    await searchInput.fill("SBOM");
    await page.getByRole("button", { name: /SBOM & Supply Chain/i }).click();

    await expect(page).toHaveURL(/\/dashboard\/supply-chain/);
    await expect(page.getByText(/SBOM & Supply Chain Security/i)).toBeVisible();
    await assertNoHorizontalOverflow(page, "/dashboard/supply-chain");
  });

  test("7. Interactive UI Logout preserves prefilled email, clears session, re-logins to /dashboard + AUDITOR read-only banner", async ({
    page,
    context,
  }) => {
    const email = `e2e-relogin-${Date.now()}-${Math.floor(Math.random() * 1000)}@veydris.test`;
    const password = "ReLoginStrong!2026";
    await page.goto("/register");
    await page.getByPlaceholder(/Alex Rivera/i).fill("Relogin Lead");
    await page.getByPlaceholder(/admin@yourcompany\.com/i).fill(email);
    await page.getByPlaceholder(/Minimum 8 characters/i).fill(password);
    await page.locator('button[type="submit"]').click();
    await expect(page).toHaveURL(/\/dashboard/, { timeout: 15_000 });

    await dismissOnboardingIfShown(page);

    // Real interactive logout via Command Palette
    await page.getByRole("button", { name: "Open Command Palette" }).click();
    await page.getByRole("button", { name: /Sign Out of Console Account/i }).click();
    await expect(page).toHaveURL(/\/login/, { timeout: 15_000 });
    await expect(page.locator("#login-email")).toHaveValue(email);

    await page.locator("#login-password").fill(password);
    await page.locator('button[type="submit"]').click();
    await expect(page).toHaveURL(/\/dashboard/, { timeout: 15_000 });

    // Invite a real DB-backed AUDITOR via workspace Admin API and activate via /reset-password
    const auditorEmail = `e2e-auditor-${Date.now()}-${Math.floor(Math.random() * 1000)}@veydris.test`;
    const inviteRes = await page.request.post("/api/settings/team", {
      data: { name: "E2E Auditor", email: auditorEmail, role: "AUDITOR" },
    });
    expect(inviteRes.status()).toBe(201);
    const inviteData = (await inviteRes.json()) as { inviteUrl: string };
    expect(inviteData.inviteUrl).toContain("/reset-password?token=");

    // Stop admin dashboard reads before removing its session. A late 401 redirect
    // can otherwise interrupt navigation to the auditor activation form.
    await page.goto("about:blank");
    await context.clearCookies();
    await page.goto(inviteData.inviteUrl, { waitUntil: "domcontentloaded" });
    await expect(page.locator("#reset-password")).toBeVisible({ timeout: 10_000 });
    await page.locator("#reset-password").fill("AuditorPassStrong!2026");
    await page.locator("#reset-password-confirm").fill("AuditorPassStrong!2026");
    await page.getByRole("button", { name: "Activate account", exact: true }).click();
    await expect(page).toHaveURL(/\/dashboard/, { timeout: 15_000 });

    await page.goto("/dashboard/code-analysis", { waitUntil: "domcontentloaded" });
    await expect(page.getByText(/Read-only AUDITOR mode/i)).toBeVisible({ timeout: 10_000 });
  });

  test("8. Dashboard Accessibility Landmarks, Reports Empty Standby State & Mock Scan + Remediation Modal", async ({
    page,
  }) => {
    const email = `e2e-e2e8-${Date.now()}-${Math.floor(Math.random() * 1000)}@veydris.test`;
    const password = "E2EFlowStrong!2026";
    await page.goto("/register");
    await page.getByPlaceholder(/Alex Rivera/i).fill("E2E Operator");
    await page.getByPlaceholder(/admin@yourcompany\.com/i).fill(email);
    await page.getByPlaceholder(/Minimum 8 characters/i).fill(password);
    await page.locator('button[type="submit"]').click();
    await expect(page).toHaveURL(/\/dashboard/, { timeout: 15_000 });

    await dismissOnboardingIfShown(page);

    // Empty Reports workspace qualifies absent evidence
    await page.goto("/dashboard/reports", { waitUntil: "domcontentloaded" });
    await expect(page.getByText(/No target records returned/i)).toBeVisible({ timeout: 10_000 });
    await expect(page.getByText(/directly from SQLite/i)).toHaveCount(0);

    // Accessibility landmarks: single <main>, labeled <nav>, skip link
    const navLabels = await page.locator("nav[aria-label]").count();
    const mainCount = await page.locator("main").count();
    expect(navLabels).toBeGreaterThanOrEqual(1);
    expect(mainCount).toBe(1);

    // Verify simulation isolation, then create a clearly identified manual test fixture for remediation UI.
    const scanRes = await page.evaluate(async () => {
      const r = await fetch("/api/scans", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ targetUrl: "https://scan.veydris.test", mockMode: true }),
      });
      return { status: r.status, data: await r.json() };
    });
    expect(scanRes.status).toBe(201);
    expect(scanRes.data).toMatchObject({ status: "SIMULATED", findings: [], findingsCount: 0, newSecurityScore: null });
    const list = await page.request.get(`/api/vulnerabilities?targetId=${encodeURIComponent(scanRes.data.targetId)}`);
    expect(list.status()).toBe(200);
    expect(await list.json()).toEqual([]);
    const fixture = await page.request.post("/api/vulnerabilities", { data: {
      targetId: scanRes.data.targetId, title: "E2E manual remediation fixture",
      severity: "HIGH", cvssScore: 7, cweId: "CWE-89", description: "Synthetic manual test fixture, not a scan observation.",
      affectedUrl: "https://scan.veydris.test", httpMethod: "GET",
    } });
    expect(fixture.status()).toBe(201);

    await page.goto("/dashboard/vulnerabilities", { waitUntil: "domcontentloaded" });
    const autoFix = page.getByRole("button", { name: "Remediation", exact: true }).first();
    await expect(autoFix).toBeVisible({ timeout: 10_000 });
    await autoFix.click();
    const studioDialog = page.getByRole("dialog", { name: "Interactive Remediation Studio" });
    await expect(studioDialog).toBeVisible();
    await studioDialog.getByRole("tab", { name: /Virtual Patch \(WAF\)/i }).click();
    await expect(studioDialog.getByText(/location|SecRule|cloudflare|nginx/i).first()).toBeVisible({ timeout: 10_000 });
    await page.keyboard.press("Escape");
    await expect(studioDialog).toBeHidden();

    if (scanRes.data?.targetId) {
      await page.evaluate(async (id) => {
        await fetch(`/api/targets?id=${encodeURIComponent(id)}`, { method: "DELETE" });
      }, scanRes.data.targetId);
    }
  });
});

test("overview rejects mismatched target evidence and exports the selected scope", async ({ page }) => {
  await registerAndAuthenticateWorkspaceAdmin(page, "overview-scope");
  const target = { id: "scope-a", name: "Scope A", url: "https://scope-a.test", environment: "staging" };
  const stats = {
    totalTargets: 1, activeVulnerabilities: 0, criticalVulnerabilities: 0,
    highVulnerabilities: 0, mediumVulnerabilities: 0, lowVulnerabilities: 0,
    resolvedIssues: 0, securityPostureScore: null, unassessedTargets: 1,
    severityBreakdown: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
    postureTrends: [], recentScans: [], scopedTarget: null,
  };
  let mismatch = true;
  await page.route("**/api/targets", (route) => route.fulfill({ json: [target] }));
  await page.route("**/api/stats", (route) => route.fulfill({ json: stats }));
  await page.route("**/api/stats?targetId=scope-a", (route) => route.fulfill({
    json: { ...stats, scopedTarget: mismatch ? null : target },
  }));
  await page.route("**/api/reports?format=html&targetId=scope-a", (route) => route.fulfill({
    contentType: "text/html", body: "<!doctype html><title>Scope A test record export</title>",
  }));
  await page.goto("/dashboard");
  const exportButton = page.getByRole("button", { name: "Export selected scope" });
  await expect(exportButton).toBeEnabled();
  await page.getByLabel("Target Scope:").selectOption(target.id);
  await expect(page.getByRole("alert").filter({ hasText: "Unable to load records for the selected scope" })).toBeVisible();
  await expect(exportButton).toBeDisabled();
  mismatch = false;
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(exportButton).toBeEnabled();
  const request = page.waitForRequest((req) => new URL(req.url()).pathname === "/api/reports");
  const download = page.waitForEvent("download");
  await exportButton.click();
  expect(new URL((await request).url()).searchParams.get("targetId")).toBe(target.id);
  await download;
});

test("workspace notifications distinguish failed reads from empty records and recover focus", async ({ page }) => {
  await registerAndAuthenticateWorkspaceAdmin(page, "notification-records");
  let available = false;
  await page.route("**/api/vulnerabilities?status=OPEN&limit=4", (route) => available
    ? route.fulfill({ json: [] })
    : route.fulfill({ status: 503, json: { error: "Unavailable" } }));
  await page.route("**/api/scans?limit=3", (route) => route.fulfill({ json: [] }));
  await page.goto("/dashboard/scans");
  const trigger = page.getByRole("button", { name: "Security Notifications" });
  await trigger.click();
  const panel = page.getByRole("dialog", { name: "Workspace notifications" });
  await expect(panel.getByRole("alert")).toContainText("Workspace records are unavailable.");
  await expect(panel.getByText(/No open finding records/)).toHaveCount(0);
  available = true;
  await panel.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(panel.getByText(/No open finding records/)).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(panel).toBeHidden();
  await expect(trigger).toBeFocused();
});

test("mobile navigation unlocks the main view after resizing to desktop", async ({ page }) => {
  await registerAndAuthenticateWorkspaceAdmin(page, "mobile-navigation");
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/dashboard/scans");
  const menu = page.getByRole("button", { name: "Toggle Navigation Menu" });
  await menu.click();
  const drawer = page.getByRole("dialog", { name: "Navigation menu" });
  await expect(drawer).toBeVisible();
  await expect(page.locator("#main-content")).toHaveAttribute("inert", "");
  await page.setViewportSize({ width: 1280, height: 900 });
  await expect(drawer).toHaveCount(0);
  await expect(page.locator("#main-content")).not.toHaveAttribute("inert", "");
  await expect.poll(() => page.evaluate(() => document.body.style.overflow)).not.toBe("hidden");
  await expect(page.getByText("Live network scanning", { exact: true }).first()).toBeVisible();
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(menu).toHaveAttribute("aria-expanded", "false");
  await menu.click();
  await expect(drawer).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(drawer).toHaveCount(0);
  await expect(menu).toHaveAttribute("aria-expanded", "false");
});

test("finding pagination preserves committed scope and reports malformed reads as unavailable", async ({ page }) => {
  await registerAndAuthenticateWorkspaceAdmin(page, "finding-pages");
  const item = { id: "fixture-record", targetId: "fixture-target", title: "Page fixture", severity: "INFO", status: "OPEN", cvssScore: 0, affectedUrl: "https://example.test", httpMethod: "GET", description: "Synthetic browser fixture", detectedAt: "2026-01-01T00:00:00.000Z" };
  let malformed = false;
  await page.route("**/api/targets", route => route.fulfill({ json: [{ id: item.targetId, name: "Fixture target" }] }));
  await page.route("**/api/vulnerabilities?*", route => {
    const params = new URL(route.request().url()).searchParams;
    if (params.get("format") !== "paginated") return route.continue();
    expect(params.get("targetId")).toBe(item.targetId);
    expect(params.get("limit")).toBe("50");
    const requestedPage = Number(params.get("page"));
    return route.fulfill({ json: malformed ? {} : { items: [{ ...item, title: `Page ${requestedPage} fixture` }], page: requestedPage, total: 51, totalPages: 2, limit: 50 } });
  });
  await page.goto(`/dashboard/vulnerabilities?targetId=${item.targetId}&severity=INFO`);
  await expect(page.getByText("Page 1 fixture", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Next page" }).click();
  await expect(page.getByText("Page 2 fixture", { exact: true })).toBeVisible();
  await expect(page).toHaveURL(/page=2/);
  await expect(page.getByRole("button", { name: "Next page" })).toBeDisabled();
  malformed = true;
  await page.getByRole("button", { name: "Refresh", exact: true }).click();
  await expect(page.getByText("Finding records unavailable. Retry to load this page.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Export page CSV" })).toBeDisabled();
  await expect(page.getByText("Page 2 fixture", { exact: true })).toHaveCount(0);
});

test("target inventory separates page totals, unavailable records and destructive confirmation", async ({ page }) => {
  await registerAndAuthenticateWorkspaceAdmin(page, "inventory-pages");
  const session = await (await page.request.get("/api/auth/session")).json();
  const workspaceId = session.user.workspaceId;
  let malformed = false;
  await page.route("**/api/targets?*", route => {
    const params = new URL(route.request().url()).searchParams;
    if (params.get("format") !== "paginated") return route.continue();
    expect(params.get("limit")).toBe("50");
    const requestedPage = Number(params.get("page"));
    const item = { id: `fixture-${requestedPage}`, workspaceId, name: `Inventory page ${requestedPage}`, url: "https://example.test", environment: "staging", sslStatus: "Unassessed", securityScore: 0, createdAt: "2026-01-01T00:00:00Z", lastScannedAt: null, _count: { vulnerabilities: 0, scanJobs: 0, codeAnalyses: 0 } };
    return route.fulfill({ json: malformed ? {} : { items: [item], total: 51, page: requestedPage, limit: 50, totalPages: 2 } });
  });
  await page.goto("/dashboard/targets");
  await dismissOnboardingIfShown(page);
  await expect(page.getByRole("heading", { name: "Inventory page 1" })).toBeVisible();
  await page.getByRole("button", { name: "Next", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Inventory page 2" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Next", exact: true })).toBeDisabled();
  await page.getByRole("button", { name: "Delete target Inventory page 2" }).click();
  const dialog = page.getByRole("dialog", { name: "Delete Monitored Target" });
  await expect(dialog.getByRole("button", { name: "Delete Target", exact: true })).toBeDisabled();
  await dialog.getByRole("checkbox").check();
  await expect(dialog.getByRole("button", { name: "Delete Target", exact: true })).toBeEnabled();
  await dialog.getByRole("button", { name: "Close modal" }).click();
  malformed = true;
  await page.getByRole("button", { name: "Refresh", exact: true }).click();
  await expect(page.getByText("Target records unavailable. No inventory totals are established.")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Inventory page 2" })).toHaveCount(0);
});

test("report scope exports the displayed JSON and suppresses downloads when records are unavailable", async ({ page }) => {
  await registerAndAuthenticateWorkspaceAdmin(page, "report-scope");
  const response = await page.request.post("/api/targets", { data: { name: "Report scope fixture", url: "https://report-scope.example.test", environment: "staging" } });
  expect(response.status()).toBe(201);
  const target = await response.json();
  await page.goto("/dashboard/reports");
  await dismissOnboardingIfShown(page);
  await page.getByLabel("Report target scope").selectOption(target.id);
  await expect(page.getByText("Target: Report scope fixture", { exact: false })).toBeVisible();
  const downloadPromise = page.waitForEvent("download");
  await page.getByRole("button", { name: "JSON", exact: true }).click();
  const download = await downloadPromise;
  const { readFile } = await import("node:fs/promises");
  const saved = JSON.parse(await readFile(await download.path(), "utf8"));
  expect(saved.scope.targetId).toBe(target.id);
  expect(saved.targets.map((item: { id: string }) => item.id)).toEqual([target.id]);
  await page.route(url => url.pathname === "/api/reports" && url.searchParams.get("format") === "json", route => route.fulfill({ status: 503, json: { error: "Unavailable" } }));
  await page.getByRole("button", { name: "Refresh report" }).click();
  await expect(page.getByText("Report records unavailable for this scope.")).toBeVisible();
  await expect(page.getByRole("button", { name: "JSON", exact: true })).toHaveCount(0);
});

test("inventory changes reach reports and survive a fresh page load", async ({ page }) => {
  await registerAndAuthenticateWorkspaceAdmin(page, "inventory-report");
  const created = await page.request.post("/api/targets", {
    data: { name: "Checkout staging", url: "https://checkout.example.test", environment: "staging" },
  });
  expect(created.status()).toBe(201);
  const { id } = await created.json();
  await page.goto("/dashboard/targets");
  await dismissOnboardingIfShown(page);
  await expect(page.getByRole("heading", { name: "Checkout staging" })).toBeVisible();
  await page.goto("/dashboard/reports");
  const scope = page.getByLabel("Report target scope");
  await scope.selectOption(id);
  await expect(page.getByText(/Target: Checkout staging/)).toBeVisible();

  const removed = await page.request.delete("/api/targets", { data: { id } });
  expect(removed.status()).toBe(200);
  await page.goto("/dashboard/reports");
  await expect(scope).toBeEnabled();
  await expect(scope.locator("option").filter({ hasText: "Checkout staging" })).toHaveCount(0);
  const inventory = await page.request.get("/api/targets");
  expect(inventory.status()).toBe(200);
  expect(await inventory.json()).toEqual([]);
});

test("local production server reports database readiness and protects private records", async ({ request }) => {
  const health = await request.get("/api/health?strict=true");
  expect(health.status()).toBe(200);
  expect(health.headers()["cache-control"]).toContain("no-store");
  const status = await health.json();
  expect(status).toMatchObject({
    status: "healthy",
    database: { status: "connected" },
    engineStatusBasis: "configuration_not_probe",
    engines: { dastScanner: "paused", stressWorkerPool: "model_only", astSastAnalyzer: "not_probed" },
  });
  expect(status).not.toHaveProperty("environmentAudit");
  expect(status).not.toHaveProperty("system");
  for (const path of ["/api/targets", "/api/scans", "/api/settings/webhook"]) {
    const response = await request.get(path, { maxRedirects: 0 });
    expect(response.status(), path).toBe(401);
  }
});

test("Practice leaves history empty and an original review survives reload", async ({ page }) => {
  await registerAndAuthenticateWorkspaceAdmin(page, "practice");
  await page.goto("/dashboard/code-analysis");
  await dismissOnboardingIfShown(page);
  const history = page.getByText(/Recent history \(/);
  await expect(history).toContainText("(0)");
  await page.getByRole("button", { name: "Sample 2" }).click();
  const run = page.getByRole("button", { name: "Run SAST & Quality Gate" });
  await run.click();
  await expect(page.getByText(/This result was not saved/)).toBeVisible();
  await expect(page.getByRole("button", { name: "SARIF", exact: true })).toBeDisabled();
  await expect(history).toContainText("(0)");
  await page.getByLabel("Source code to analyze").fill("export const checkout = (price: number) => price * 2;");
  await page.getByLabel("File Name", { exact: true }).fill("checkout-review.ts");
  await run.click();
  await expect(history).toContainText("(1)");
  await page.reload();
  await expect(history).toContainText("(1)");
  await history.click();
  await expect(page.getByText("checkout-review.ts", { exact: true }).first()).toBeVisible();
});

test("release review follows login and exports only the selected workspace application", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("link",{name:"Sign in for workspace review",exact:true}).click();
  await expect(page).toHaveURL(/login\?from=(%2F|\/)dashboard(%2F|\/)review/i);
  await page.locator('a[href="/register?from=/dashboard/review"]').first().click();
  await page.getByPlaceholder(/Alex Rivera/i).fill("Review Owner");
  await page.getByPlaceholder(/admin@yourcompany\.com/i).fill("review-"+Date.now()+"@veydris.test");
  await page.getByPlaceholder(/Minimum 8 characters/i).fill("ReviewPass!2026");
  await page.locator('button[type="submit"]').click();
  await expect(page).toHaveURL(/\/dashboard\/review$/, {timeout:15000});
  await expect(page.getByText(/No registered applications/)).toBeVisible();
  const reviewUrl = page.url();
  await page.getByRole("link",{name:"Manage applications"}).click();
  await page.getByRole("button",{name:"Add Target Domain"}).click();
  await page.getByLabel("Target name").fill("Cart");
  await page.getByLabel("Target URL").fill("https://cart.example.test");
  await page.getByRole("dialog").locator("select[name=environment]").selectOption("staging");
  const savingTarget = page.waitForResponse(r => r.url().endsWith("/api/targets") && r.request().method() === "POST");
  await page.getByRole("button",{name:"Register Target"}).click();
  const created = await savingTarget;
  expect(created.status()).toBe(201);
  const {id} = await created.json();
  await page.goto(reviewUrl);
  await page.getByLabel("Registered application").selectOption(id);
  const commitUrl = "https://github.com/example/store/commit/" + "a".repeat(40);
  await page.getByLabel(/GitHub commit URL/).fill(commitUrl);
  await page.getByRole("button",{name:"Start workspace review"}).click();
  await expect(page.getByText("Cart · staging",{exact:true})).toBeVisible();
  const check = page.getByRole("button", { name: "Check commit and CI" });
  await check.click();
  await expect(page.getByText(/Commit lookups are not enabled/)).toBeVisible();
  const gitHubCommit = {
    basis: "PUBLIC_GITHUB_COMMIT", repository: "example/store",
    sha: "a".repeat(40), checkedAt: "2027-01-01T12:00:00.000Z",
    checks: { state: "available", total: 2, runs: [
      { id: 1, name: "Production build", status: "completed", conclusion: "failure" },
      { id: 2, name: "Mobile E2E", status: "queued", conclusion: null },
    ] },
  };
  await page.route("**/api/review/github-commit", async route => {
    expect(route.request().postDataJSON()).toEqual({ targetId: id, commitUrl });
    await route.fulfill({ json: gitHubCommit });
  });
  await check.click();
  await expect(page.getByText(/GitHub returned this commit for/)).toBeVisible();
  await expect(page.getByText(/Review first:.*Production build/)).toBeVisible();
  await page.getByText("See GitHub checks (2 of 2)").click();
  await expect(page.getByText("Mobile E2E · queued")).toBeVisible();
  const saving=page.waitForEvent("download");
  await page.getByRole("button",{name:/Download review/}).click();
  const {readFile}=await import("node:fs/promises");
  const record=JSON.parse(await readFile(await (await saving).path(),"utf8"));
  expect(record.context).toEqual({target:{id,name:"Cart",environment:"staging"},commitUrl,gitHubCommit});
  expect(record.result.verdict).toBe("Evidence missing");
  await assertNoHorizontalOverflow(page,"/dashboard/review");
});

test("a revoked review session returns to sign-in with the review destination", async ({ page }) => {
  await registerAndAuthenticateWorkspaceAdmin(page, "revoked-review");
  const previous = await page.context().cookies();
  expect((await page.request.delete("/api/auth/session")).ok()).toBe(true);
  await page.context().addCookies(previous);
  await page.goto("/dashboard/review");
  await expect(page).toHaveURL(/\/login\?from=(%2F|\/)dashboard(%2F|\/)review/i);
  expect((await page.context().cookies()).some(cookie => cookie.name === "veydris_session")).toBe(false);
});
