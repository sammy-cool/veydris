/**
 * Centralized Single Source of Truth for Telemetry SDK configuration.
 * Telemetry is strictly opt-in:
 *   - NEXT_PUBLIC_SENTINEL_ENABLED="true"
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

function extractOrigin(url: string): string {
  try {
    return new URL(url).origin;
  } catch {
    return "";
  }
}

export function getTelemetryConfig(): TelemetryConfig {
  const scriptUrl = (process.env.NEXT_PUBLIC_SENTINEL_URL || "").trim();
  const projectId = (process.env.NEXT_PUBLIC_SENTINEL_PROJECT_ID || "").trim();
  const publicKey = (process.env.NEXT_PUBLIC_SENTINEL_KEY || "").trim();
  const serviceName = (process.env.NEXT_PUBLIC_SENTINEL_SERVICE || "veydris").trim();
  const enabledFlag = process.env.NEXT_PUBLIC_SENTINEL_ENABLED;

  const enabled =
    enabledFlag === "true" &&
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
