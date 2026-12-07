import { z } from "zod";
import { SCANNER_CONSTANTS } from "@/constants";

/**
 * Centralized Zod-validated Environment Schema.
 * Provides typed, fail-safe access to runtime environment variables
 * with deterministic defaults for local, test, and production pods.
 */
function parseMaxConcurrentScans(val: string | undefined): number {
  if (!val) return SCANNER_CONSTANTS.DEFAULT_MAX_CONCURRENT_SCANS;
  const parsed = Number.parseInt(val, 10);
  return Number.isFinite(parsed) && parsed > 0
    ? parsed
    : SCANNER_CONSTANTS.DEFAULT_MAX_CONCURRENT_SCANS;
}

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
  STRICT_ENV_CHECK: z
    .enum(["true", "false"])
    .optional()
    .transform((v) => v === "true"),
  MAX_CONCURRENT_SCANS: z
    .string()
    .optional()
    .transform(parseMaxConcurrentScans),
  DATABASE_URL: z.string().optional(),
  TURSO_DATABASE_URL: z.string().optional(),
  TURSO_AUTH_TOKEN: z.string().optional(),
  TURSO_TOKEN: z.string().optional(),
});

export type AppEnv = z.infer<typeof envSchema>;

export interface EnvManifestEntry {
  key: string;
  tier: "critical" | "optional";
  purpose: string;
  aliases?: readonly string[];
  hasBuiltinDefault?: boolean;
}

export const ENV_MANIFEST: readonly EnvManifestEntry[] = [
  { key: "SESSION_SECRET", tier: "critical", purpose: "HMAC-SHA256 session cookie signing key" },
  { key: "ENCRYPTION_KEY", tier: "optional", purpose: "Dedicated AES-256-GCM at-rest encryption key (separated from SESSION_SECRET)" },
  {
    key: "TURSO_DATABASE_URL",
    aliases: ["DATABASE_URL"],
    tier: "optional",
    purpose: "Turso libSQL cloud URL (falls back to local SQLite WAL)",
  },
  {
    key: "TURSO_AUTH_TOKEN",
    aliases: ["TURSO_TOKEN"],
    tier: "optional",
    purpose: "Turso libSQL authentication token (also reads TURSO_TOKEN alias)",
  },
  {
    key: "NEXT_PUBLIC_APP_URL",
    aliases: ["APP_URL", "RENDER_EXTERNAL_URL"],
    tier: "optional",
    purpose: "Public canonical app URL (Render automatically provides RENDER_EXTERNAL_URL)",
  },
  { key: "ALLOW_PUBLIC_REGISTRATION", tier: "optional", purpose: "Allow self-service Workspace creation in production" },
  { key: "WEBHOOK_SECRET", tier: "optional", purpose: "HMAC-SHA256 signing secret for outbound alert webhooks" },
  { key: "MAX_CONCURRENT_SCANS", tier: "optional", purpose: "Max concurrent DAST scan slots" },
  {
    key: "NEXT_PUBLIC_SENTINEL_ENABLED",
    hasBuiltinDefault: true,
    tier: "optional",
    purpose: "Enable/disable Sentinel browser telemetry SDK ('false' to disable)",
  },
  {
    key: "NEXT_PUBLIC_SENTINEL_URL",
    hasBuiltinDefault: true,
    tier: "optional",
    purpose: "Sentinel telemetry SDK script URL (has built-in production default)",
  },
  {
    key: "NEXT_PUBLIC_SENTINEL_PROJECT_ID",
    hasBuiltinDefault: true,
    tier: "optional",
    purpose: "Sentinel telemetry project identifier (has built-in default)",
  },
  {
    key: "NEXT_PUBLIC_SENTINEL_KEY",
    hasBuiltinDefault: true,
    tier: "optional",
    purpose: "Sentinel telemetry public ingest key (has built-in default)",
  },
  {
    key: "NEXT_PUBLIC_SENTINEL_SERVICE",
    hasBuiltinDefault: true,
    tier: "optional",
    purpose: "Sentinel telemetry service tag (defaults to 'veydris')",
  },
  { key: "STRICT_ENV_CHECK", tier: "optional", purpose: "Fail server boot if critical production env vars are missing" },
] as const;

export interface EnvAuditReport {
  nodeEnv: string;
  totalVars: number;
  configuredCount: number;
  missingCritical: string[];
  missingOptional: string[];
  strictModeEnabled: boolean;
}

function isEnvEntryConfigured(entry: EnvManifestEntry): boolean {
  const keys = entry.aliases ? [entry.key, ...entry.aliases] : [entry.key];
  return keys.some((k) => {
    const val = process.env[k];
    return Boolean(val && val.trim().length > 0);
  });
}

/**
 * Audits all system environment variables without exposing any secret values.
 */
export function getEnvAudit(): EnvAuditReport {
  const missingCritical: string[] = [];
  const missingOptional: string[] = [];
  let configuredCount = 0;

  for (const entry of ENV_MANIFEST) {
    if (isEnvEntryConfigured(entry) || entry.hasBuiltinDefault) {
      configuredCount++;
    } else if (entry.tier === "critical") {
      missingCritical.push(entry.key);
    } else {
      missingOptional.push(entry.key);
    }
  }

  return {
    nodeEnv: process.env.NODE_ENV || "development",
    totalVars: ENV_MANIFEST.length,
    configuredCount,
    missingCritical,
    missingOptional,
    strictModeEnabled: process.env.STRICT_ENV_CHECK === "true",
  };
}

/**
 * Parses and returns validated environment variables.
 * Reads process.env dynamically so runtime overrides in tests take effect immediately.
 */
export function getEnv(): AppEnv {
  const parsed = envSchema.safeParse(process.env);
  if (parsed.success) {
    return parsed.data;
  }

  // Preserve valid credentials and URLs even when an unrelated field (e.g. NEXT_PUBLIC_APP_URL) fails schema parsing
  return {
    NODE_ENV:
      process.env.NODE_ENV === "production" || process.env.NODE_ENV === "test"
        ? process.env.NODE_ENV
        : "development",
    APP_URL: process.env.APP_URL || undefined,
    RENDER_EXTERNAL_URL: process.env.RENDER_EXTERNAL_URL || undefined,
    SESSION_SECRET: process.env.SESSION_SECRET || undefined,
    ALLOW_PUBLIC_REGISTRATION: process.env.ALLOW_PUBLIC_REGISTRATION === "true",
    STRICT_ENV_CHECK: process.env.STRICT_ENV_CHECK === "true",
    MAX_CONCURRENT_SCANS: parseMaxConcurrentScans(process.env.MAX_CONCURRENT_SCANS),
    DATABASE_URL: process.env.DATABASE_URL || undefined,
    TURSO_DATABASE_URL: process.env.TURSO_DATABASE_URL || undefined,
    TURSO_AUTH_TOKEN: process.env.TURSO_AUTH_TOKEN || undefined,
    TURSO_TOKEN: process.env.TURSO_TOKEN || undefined,
  };
}
