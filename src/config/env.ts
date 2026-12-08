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
  NEXT_PUBLIC_APP_URL: z.preprocess(
    (v) => (typeof v === "string" && v.trim() === "" ? undefined : v),
    z.string().url().optional()
  ),
  APP_URL: z.string().optional(),
  RENDER_EXTERNAL_URL: z.string().optional(),
  SESSION_SECRET: z.string().min(1).optional(),
  ENCRYPTION_KEY: z.string().optional(),
  WEBHOOK_SECRET: z.string().optional(),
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
  // Required in production: ensures Edge Middleware & Node runtime share one signing key across restarts
  {
    key: "SESSION_SECRET",
    tier: "critical",
    purpose: "HMAC-SHA256 session cookie signing key (Add manually in Render/Prod)",
  },
  // Recommended in production: isolates DB TOTP/Sonar encryption key from SESSION_SECRET rotation
  {
    key: "ENCRYPTION_KEY",
    tier: "optional",
    purpose: "Dedicated AES-256-GCM at-rest encryption key (Recommended in Render/Prod)",
  },
  // Required on Render for persistent storage; unset locally falls back to SQLite file:./dev.db
  {
    key: "TURSO_DATABASE_URL",
    aliases: ["DATABASE_URL"],
    tier: "optional",
    purpose: "Turso libSQL cloud URL (Add on Render; falls back to local SQLite WAL)",
  },
  // Required whenever TURSO_DATABASE_URL is set (legacy TURSO_TOKEN alias also supported)
  {
    key: "TURSO_AUTH_TOKEN",
    aliases: ["TURSO_TOKEN"],
    tier: "optional",
    purpose: "Turso libSQL authentication token (Add on Render; covers TURSO_TOKEN alias)",
  },
  // Optional: Render auto-injects RENDER_EXTERNAL_URL; set manually only for custom domains
  {
    key: "NEXT_PUBLIC_APP_URL",
    aliases: ["APP_URL", "RENDER_EXTERNAL_URL"],
    tier: "optional",
    purpose: "Public canonical app URL (Auto-covered by Render RENDER_EXTERNAL_URL)",
  },
  // Public SaaS perimeter toggle: "true" = open self-service Workspaces, "false" = invite-only after 1st Admin
  {
    key: "ALLOW_PUBLIC_REGISTRATION",
    tier: "optional",
    purpose: "Allow self-service Workspace signup in prod ('true' SaaS / 'false' invite-only)",
  },
  // Optional: signs outbound Slack/custom alert webhooks (`X-Veydris-Signature`); not needed unless verifying HMAC
  {
    key: "WEBHOOK_SECRET",
    tier: "optional",
    purpose: "HMAC-SHA256 signing secret for outbound alert webhooks (Optional)",
  },
  // Optional: concurrency guard for 512 MiB pods (defaults cleanly to 2)
  {
    key: "MAX_CONCURRENT_SCANS",
    tier: "optional",
    purpose: "Max concurrent DAST scan slots (Optional; defaults to 2)",
  },
  // Optional telemetry controls: production defaults already built into src/config/telemetry.ts
  {
    key: "NEXT_PUBLIC_SENTINEL_ENABLED",
    hasBuiltinDefault: true,
    tier: "optional",
    purpose: "Enable/disable Sentinel browser telemetry SDK ('false' to opt out; built-in default)",
  },
  {
    key: "NEXT_PUBLIC_SENTINEL_URL",
    hasBuiltinDefault: true,
    tier: "optional",
    purpose: "Sentinel telemetry SDK script URL (Built-in default; override only for custom instance)",
  },
  {
    key: "NEXT_PUBLIC_SENTINEL_PROJECT_ID",
    hasBuiltinDefault: true,
    tier: "optional",
    purpose: "Sentinel telemetry project identifier (Built-in default; no manual Render var needed)",
  },
  {
    key: "NEXT_PUBLIC_SENTINEL_KEY",
    hasBuiltinDefault: true,
    tier: "optional",
    purpose: "Sentinel telemetry public ingest key (Built-in default; no manual Render var needed)",
  },
  {
    key: "NEXT_PUBLIC_SENTINEL_SERVICE",
    hasBuiltinDefault: true,
    tier: "optional",
    purpose: "Sentinel telemetry service tag (Built-in default 'veydris')",
  },
  // Optional fail-fast startup gate (defaults to warning log so pod boots cleanly unless set "true")
  {
    key: "STRICT_ENV_CHECK",
    tier: "optional",
    purpose: "Fail server boot if critical production env vars are missing (Optional; default false)",
  },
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
  const rawNextUrl = process.env.NEXT_PUBLIC_APP_URL?.trim();
  const validNextUrl = rawNextUrl && URL.canParse(rawNextUrl) ? rawNextUrl : undefined;
  return {
    NODE_ENV:
      process.env.NODE_ENV === "production" || process.env.NODE_ENV === "test"
        ? process.env.NODE_ENV
        : "development",
    NEXT_PUBLIC_APP_URL: validNextUrl,
    APP_URL: process.env.APP_URL || undefined,
    RENDER_EXTERNAL_URL: process.env.RENDER_EXTERNAL_URL || undefined,
    SESSION_SECRET: process.env.SESSION_SECRET || undefined,
    ENCRYPTION_KEY: process.env.ENCRYPTION_KEY || undefined,
    WEBHOOK_SECRET: process.env.WEBHOOK_SECRET || undefined,
    ALLOW_PUBLIC_REGISTRATION: process.env.ALLOW_PUBLIC_REGISTRATION === "true",
    STRICT_ENV_CHECK: process.env.STRICT_ENV_CHECK === "true",
    MAX_CONCURRENT_SCANS: parseMaxConcurrentScans(process.env.MAX_CONCURRENT_SCANS),
    DATABASE_URL: process.env.DATABASE_URL || undefined,
    TURSO_DATABASE_URL: process.env.TURSO_DATABASE_URL || undefined,
    TURSO_AUTH_TOKEN: process.env.TURSO_AUTH_TOKEN || undefined,
    TURSO_TOKEN: process.env.TURSO_TOKEN || undefined,
  };
}
