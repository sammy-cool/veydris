import { defineConfig } from "vitest/config";
import { fileURLToPath } from "node:url";

const databaseUrl = process.env.DATABASE_URL?.trim();
if (process.env.TURSO_DATABASE_URL?.trim() || (databaseUrl && !databaseUrl.startsWith("file:"))) {
  throw new Error("Veydris tests require disposable local SQLite. Unset TURSO_DATABASE_URL and use a local file: DATABASE_URL.");
}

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
