import { resolveTelemetryConfig } from "./telemetry-policy.mjs";

export type TelemetryConfig = ReturnType<typeof resolveTelemetryConfig>;

/** Explicit NEXT_PUBLIC_ references allow Next.js to inline the build configuration. */
export function getTelemetryConfig(): TelemetryConfig {
  return resolveTelemetryConfig({
    NEXT_PUBLIC_SENTINEL_ENABLED: process.env.NEXT_PUBLIC_SENTINEL_ENABLED,
    NEXT_PUBLIC_SENTINEL_URL: process.env.NEXT_PUBLIC_SENTINEL_URL,
    NEXT_PUBLIC_SENTINEL_PROJECT_ID: process.env.NEXT_PUBLIC_SENTINEL_PROJECT_ID,
    NEXT_PUBLIC_SENTINEL_KEY: process.env.NEXT_PUBLIC_SENTINEL_KEY,
    NEXT_PUBLIC_SENTINEL_SERVICE: process.env.NEXT_PUBLIC_SENTINEL_SERVICE,
  });
}
