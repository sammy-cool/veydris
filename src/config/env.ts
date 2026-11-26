import { z } from "zod";
import { SCANNER_CONSTANTS } from "@/constants";

/**
 * Centralized Zod-validated Environment Schema.
 * Provides typed, fail-safe access to runtime environment variables
 * with deterministic defaults for local, test, and production pods.
 */
export const envSchema = z.object({
  NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
  NEXT_PUBLIC_APP_URL: z.string().url().optional(),
  APP_URL: z.string().optional(),
  RENDER_EXTERNAL_URL: z.string().optional(),
  SESSION_SECRET: z.string().min(1).optional(),
  ALLOW_PUBLIC_REGISTRATION: z
    .enum(["true", "false"])
    .optional()
    .transform((v) => v === "true"),
  MAX_CONCURRENT_SCANS: z
    .string()
    .optional()
    .transform((val) => {
      if (!val) return SCANNER_CONSTANTS.DEFAULT_MAX_CONCURRENT_SCANS;
      const parsed = Number.parseInt(val, 10);
      return Number.isFinite(parsed) && parsed > 0
        ? parsed
        : SCANNER_CONSTANTS.DEFAULT_MAX_CONCURRENT_SCANS;
    }),
  TURSO_DATABASE_URL: z.string().optional(),
  TURSO_AUTH_TOKEN: z.string().optional(),
});

export type AppEnv = z.infer<typeof envSchema>;

/**
 * Parses and returns validated environment variables.
 * Reads process.env dynamically so runtime overrides in tests take effect immediately.
 */
export function getEnv(): AppEnv {
  const parsed = envSchema.safeParse(process.env);
  if (parsed.success) {
    return parsed.data;
  }

  return {
    NODE_ENV:
      process.env.NODE_ENV === "production" || process.env.NODE_ENV === "test"
        ? process.env.NODE_ENV
        : "development",
    ALLOW_PUBLIC_REGISTRATION: process.env.ALLOW_PUBLIC_REGISTRATION === "true",
    MAX_CONCURRENT_SCANS: SCANNER_CONSTANTS.DEFAULT_MAX_CONCURRENT_SCANS,
  };
}
