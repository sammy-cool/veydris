import { describe, it, expect, vi } from "vitest";
import pkg from "../../package.json";
import {
  APP_META,
  AUTH_CONSTANTS,
  PERIMETER_CONSTANTS,
  RATE_LIMIT_CONSTANTS,
  SCANNER_CONSTANTS,
  SEVERITY_PENALTIES,
  TLS_POSTURE_PENALTIES,
  SCORE_GRADE_THRESHOLDS,
} from "@/constants";
import { BRAND, getTelemetryConfig } from "@/config";
import { resolveTelemetryConfig } from "@/config/telemetry-policy.mjs";

describe("Centralized Constants (@/constants) & Config (@/config)", () => {
  it("keeps APP_META.version synchronized with package.json", () => {
    expect(APP_META.version).toBe(pkg.version);
    expect(APP_META.apiSpecVersion).toBe("3.1.0");
  });

  it("exposes consistent AUTH_CONSTANTS & PERIMETER_CONSTANTS", () => {
    expect(AUTH_CONSTANTS.SESSION_COOKIE_NAME).toBe("veydris_session");
    expect(AUTH_CONSTANTS.SESSION_MAX_AGE_MS).toBe(AUTH_CONSTANTS.SESSION_MAX_AGE_SECONDS * 1000);
    expect(AUTH_CONSTANTS.MIN_PASSWORD_LENGTH).toBeGreaterThanOrEqual(6);
    expect(AUTH_CONSTANTS.ROLES).toEqual(["ADMIN", "OPERATOR", "AUDITOR"]);

    expect(PERIMETER_CONSTANTS.PUBLIC_API_PREFIXES).toContain("/api/health");
    expect(PERIMETER_CONSTANTS.PUBLIC_API_PREFIXES).toContain("/api/docs");
    expect(PERIMETER_CONSTANTS.BASELINE_SECURITY_HEADERS["X-Frame-Options"]).toBe("DENY");
  });

  it("exposes valid RATE_LIMIT_CONSTANTS & SCANNER_CONSTANTS", () => {
    expect(RATE_LIMIT_CONSTANTS.DEFAULT_MAX_REQUESTS).toBeGreaterThan(0);
    expect(RATE_LIMIT_CONSTANTS.DEFAULT_WINDOW_MS).toBeGreaterThan(0);
    expect(SCANNER_CONSTANTS.DEFAULT_MAX_CONCURRENT_SCANS).toBeGreaterThanOrEqual(1);
  });

  it("exposes ordered SEVERITY_PENALTIES & SCORE_GRADE_THRESHOLDS", () => {
    expect(SEVERITY_PENALTIES.CRITICAL).toBeGreaterThan(SEVERITY_PENALTIES.HIGH);
    expect(SEVERITY_PENALTIES.HIGH).toBeGreaterThan(SEVERITY_PENALTIES.MEDIUM);
    expect(SEVERITY_PENALTIES.MEDIUM).toBeGreaterThan(SEVERITY_PENALTIES.LOW);
    expect(SEVERITY_PENALTIES.LOW).toBeGreaterThan(SEVERITY_PENALTIES.INFO);

    expect(TLS_POSTURE_PENALTIES.None).toBeGreaterThan(TLS_POSTURE_PENALTIES.Invalid);
    expect(SCORE_GRADE_THRESHOLDS.A).toBeGreaterThan(SCORE_GRADE_THRESHOLDS.B);
    expect(SCORE_GRADE_THRESHOLDS.B).toBeGreaterThan(SCORE_GRADE_THRESHOLDS.C);
    expect(SCORE_GRADE_THRESHOLDS.C).toBeGreaterThan(SCORE_GRADE_THRESHOLDS.D);
  });

  it("exposes centralized BRAND & Telemetry config via @/config barrel", () => {
    expect(BRAND.name).toBe("Veydris");
    expect(BRAND.logoPath).toBe("/icon.svg");
    vi.stubEnv("NEXT_PUBLIC_SENTINEL_ENABLED", "");
    vi.stubEnv("NEXT_PUBLIC_SENTINEL_URL", "https://telemetry.example.test/sdk.js");
    vi.stubEnv("NEXT_PUBLIC_SENTINEL_PROJECT_ID", "example-project");
    vi.stubEnv("NEXT_PUBLIC_SENTINEL_KEY", "example-public-key");
    vi.stubEnv("NEXT_PUBLIC_SENTINEL_SERVICE", "");
    try {
      expect(getTelemetryConfig().enabled).toBe(false);
      expect(getTelemetryConfig().origin).toBe("");
      vi.stubEnv("NEXT_PUBLIC_SENTINEL_ENABLED", "true");
      const telemetry = getTelemetryConfig();
      expect(telemetry.enabled).toBe(true);
      expect(telemetry.serviceName).toBe("veydris");
      expect(telemetry.origin).toBe("https://telemetry.example.test");
      vi.stubEnv("NEXT_PUBLIC_SENTINEL_ENABLED", "false");
      expect(getTelemetryConfig().enabled).toBe(false);
    } finally {
      vi.unstubAllEnvs();
    }
  });

  it("fails closed for incomplete or unsafe telemetry configuration", () => {
    const settings = {
      NEXT_PUBLIC_SENTINEL_ENABLED: "true",
      NEXT_PUBLIC_SENTINEL_URL: "https://telemetry.example.test/sdk.js",
      NEXT_PUBLIC_SENTINEL_PROJECT_ID: "example-project",
      NEXT_PUBLIC_SENTINEL_KEY: "example-public-key",
    };
    expect(resolveTelemetryConfig({ ...settings, NEXT_PUBLIC_SENTINEL_KEY: " " }).enabled).toBe(false);
    expect(resolveTelemetryConfig({ ...settings, NEXT_PUBLIC_SENTINEL_PROJECT_ID: "" }).enabled).toBe(false);
    for (const url of ["", "invalid", "http://example.test/sdk.js", "https://name:pass@example.test/sdk.js", "https://example.test/sdk.js#fragment"]) {
      expect(resolveTelemetryConfig({ ...settings, NEXT_PUBLIC_SENTINEL_URL: url }).enabled).toBe(false);
    }
    expect(resolveTelemetryConfig({ ...settings, NEXT_PUBLIC_SENTINEL_SERVICE: " staging " }).serviceName).toBe("staging");
  });

});
