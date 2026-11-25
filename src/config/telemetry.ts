/**
 * Centralized Single Source of Truth for Telemetry SDK configuration.
 * Values can be overridden or disabled cleanly via environment variables:
 *   - NEXT_PUBLIC_SENTINEL_ENABLED="false" to opt out
 *   - NEXT_PUBLIC_SENTINEL_URL, NEXT_PUBLIC_SENTINEL_PROJECT_ID, NEXT_PUBLIC_SENTINEL_KEY
 */
export interface TelemetryConfig {
  enabled: boolean;
  scriptUrl: string;
  origin: string;
  projectId: string;
  publicKey: string;
  serviceName: string;
}

const DEFAULT_SENTINEL_URL = "https://sentinel-e73v.onrender.com/sdk/sentinel.js";

function extractOrigin(url: string): string {
  try {
    return new URL(url).origin;
  } catch {
    return "";
  }
}

export function getTelemetryConfig(): TelemetryConfig {
  const scriptUrl = (process.env.NEXT_PUBLIC_SENTINEL_URL || DEFAULT_SENTINEL_URL).trim();
  const projectId = (process.env.NEXT_PUBLIC_SENTINEL_PROJECT_ID || "proj-1794784202511").trim();
  const publicKey = (process.env.NEXT_PUBLIC_SENTINEL_KEY || "snt_production_4807349d568a41").trim();
  const serviceName = (process.env.NEXT_PUBLIC_SENTINEL_SERVICE || "veydris").trim();
  const enabledFlag = process.env.NEXT_PUBLIC_SENTINEL_ENABLED;

  const enabled =
    enabledFlag !== "false" &&
    Boolean(scriptUrl) &&
    Boolean(projectId) &&
    Boolean(publicKey);

  return {
    enabled,
    scriptUrl,
    origin: extractOrigin(scriptUrl),
    projectId,
    publicKey,
    serviceName,
  };
}
