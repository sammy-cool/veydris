import { defineConfig } from "vitest/config";
import path from "path";

export default defineConfig({
  test: {
    environment: "node",
    fileParallelism: false,
    testTimeout: 30000,
    exclude: ["node_modules/**", ".next/**", "e2e/**"],
    coverage: {
      provider: "v8",
      reporter: ["text", "lcov", "json", "json-summary"],
      reportsDirectory: "./coverage",
      exclude: [
        "node_modules/",
        ".next/",
        "prisma/",
        "src/tests/",
        "e2e/",
        "playwright-report/",
        "test-results/",
        "coverage/",
        "scripts/",
        "bin/",
        "*.config.*",
        "next-env.d.ts",
        "src/components/**",
        "src/app/**/page.tsx",
        "src/app/**/layout.tsx",
        "src/app/**/error.tsx",
        "src/app/**/global-error.tsx",
        "src/app/**/loading.tsx",
        "src/app/**/not-found.tsx",
        "src/types/**",
        "src/lib/domain/ports.ts",
        "src/lib/stress/types.ts",
        "**/*.d.ts",
      ],
    },
  },
  resolve: {
    alias: {
      "@": path.resolve(__dirname, "./src"),
    },
  },
});
