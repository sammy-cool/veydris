import { defineConfig, devices } from "@playwright/test";

const PORT = 3100;
const BASE_URL = `http://127.0.0.1:${PORT}`;
const E2E_SESSION_SECRET =
  process.env.SESSION_SECRET || "veydris_playwright_e2e_session_secret_2026_32bytes";
process.env.SESSION_SECRET = E2E_SESSION_SECRET;

export default defineConfig({
  testDir: "./e2e",
  fullyParallel: false,
  forbidOnly: Boolean(process.env.CI),
  retries: process.env.CI ? 1 : 0,
  workers: 1,
  timeout: 45_000,
  expect: {
    timeout: 10_000,
  },
  reporter: process.env.CI ? [["list"], ["html", { open: "never" }]] : "list",
  use: {
    baseURL: BASE_URL,
    trace: "on-first-retry",
    screenshot: "only-on-failure",
  },
  projects: [
    {
      name: "desktop-chromium",
      use: {
        ...devices["Desktop Chrome"],
        viewport: { width: 1280, height: 800 },
      },
    },
    {
      name: "mobile-320",
      use: {
        ...devices["Pixel 5"],
        viewport: { width: 320, height: 640 },
      },
    },
  ],
  webServer: {
    command: `npm run start -- -p ${PORT} -H 127.0.0.1`,
    url: `${BASE_URL}/api/health`,
    reuseExistingServer: false,
    timeout: 60_000,
    env: {
      NODE_ENV: "production",
      ALLOW_PUBLIC_REGISTRATION: "true",
      NEXT_PUBLIC_SENTINEL_ENABLED: "false",
      TURSO_DATABASE_URL: "",
      TURSO_AUTH_TOKEN: "",
      TURSO_TOKEN: "",
      DATABASE_URL: process.env.DATABASE_URL?.startsWith("file:")
        ? process.env.DATABASE_URL
        : "file:./dev.db",
      SESSION_SECRET: E2E_SESSION_SECRET,
    },
  },
});
