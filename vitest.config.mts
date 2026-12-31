import { defineConfig } from "vitest/config";
import { fileURLToPath } from "node:url";

import { assertVerificationEnvironment } from "./scripts/verification-environment.mjs";

assertVerificationEnvironment();

export default defineConfig({
  // Next preserves JSX for its compiler; Vitest must transform it for execution and coverage.
  oxc: {
    jsx: { runtime: "automatic" },
  },
  test: {
    environment: "node",
    // Script tests use node:test; collect only Vitest application tests here.
    include: ["src/**/*.{test,spec}.?(c|m)[jt]s?(x)"],
    fileParallelism: false,
    allowOnly: !process.env.CI,
    testTimeout: 30000,
    exclude: ["node_modules/**", ".next/**", "e2e/**"],
    coverage: {
      provider: "v8",
      reportOnFailure: true,
      reporter: ["text", "lcov", "json", "json-summary"],
      reportsDirectory: "./coverage",
      include: ["src/**/*.{ts,tsx,mts,cts,js,jsx,mjs,cjs}"],
      exclude: ["src/tests/**", "**/*.d.{ts,mts,cts}", "**/*.{test,spec}.{ts,tsx,mts,cts,js,jsx,mjs,cjs}"],
    },
  },
  resolve: {
    alias: {
      "@": fileURLToPath(new URL("./src", import.meta.url)),
    },
  },
});
