/**
 * Centralized Single Source of Truth for Immutable App & Project Constants.
 * Unlike @/config (which handles environment-dependent runtime settings),
 * these constants represent invariant application rules, protocol defaults, and perimeter policies.
 */

export const APP_META = {
  version: "1.0.0",
  apiSpecVersion: "3.1.0",
} as const;

export const AUTH_CONSTANTS = {
  SESSION_COOKIE_NAME: "veydris_session",
  SESSION_MAX_AGE_SECONDS: 24 * 60 * 60, // 24 hours (OWASP ASVS session lifetime)
  SESSION_MAX_AGE_MS: 24 * 60 * 60 * 1000,
  MIN_PASSWORD_LENGTH: 8,
  MAX_PASSWORD_INPUT_LENGTH: 256,
  ROLES: ["ADMIN", "OPERATOR", "AUDITOR"] as const,
  DEFAULT_ROLE: "ADMIN",
  PUBLIC_REGISTRATION_ROLE: "ADMIN",
  DEFAULT_WORKSPACE_ID: "ws_default" as string,
} as const;

export const PERIMETER_CONSTANTS = {
  PUBLIC_API_PREFIXES: [
    "/api/health",
    "/api/docs",
    "/api/badge",
    "/api/auth/session",
    "/api/auth/recovery",
    "/api/oast/callback",
    "/api/sonar/webhook",
  ] as const,
  BASELINE_SECURITY_HEADERS: {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
  } as const,
} as const;

export const RATE_LIMIT_CONSTANTS = {
  DEFAULT_MAX_REQUESTS: 20,
  DEFAULT_WINDOW_MS: 60_000,
  CLEANUP_INTERVAL_MS: 60_000,
} as const;

export const SCANNER_CONSTANTS = {
  DEFAULT_MAX_CONCURRENT_SCANS: 2,
  SCAN_PROFILES: ["FAST_RECON", "OWASP_TOP_10", "FULL_DAST", "SSL_AUDIT"] as const,
  MAX_CODE_PAYLOAD_BYTES: 500_000,
  MAX_STRESS_PAYLOAD_BYTES: 64_000,
  SCHEDULE_WINDOW_HOURS: {
    "6h": 6,
    daily: 24,
    weekly: 168,
  } as Record<string, number>,
} as const;
