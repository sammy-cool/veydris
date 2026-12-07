import { describe, it, expect } from "vitest";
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
    const telemetry = getTelemetryConfig();
    expect(telemetry.serviceName).toBe("veydris");
    expect(telemetry.origin).toBe("https://sentinel-e73v.onrender.com");

    const origProj = process.env.NEXT_PUBLIC_SENTINEL_PROJECT_ID;
    const origKey = process.env.NEXT_PUBLIC_SENTINEL_KEY;
    const origEnabled = process.env.NEXT_PUBLIC_SENTINEL_ENABLED;
    try {
      delete process.env.NEXT_PUBLIC_SENTINEL_PROJECT_ID;
      delete process.env.NEXT_PUBLIC_SENTINEL_KEY;
      delete process.env.NEXT_PUBLIC_SENTINEL_ENABLED;
      const defaultTelemetry = getTelemetryConfig();
      expect(defaultTelemetry.enabled).toBe(true);
      expect(defaultTelemetry.projectId).toBe("proj-1794784202511");
      expect(defaultTelemetry.publicKey).toBe("snt_production_4807349d568a41");

      process.env.NEXT_PUBLIC_SENTINEL_PROJECT_ID = "proj-test";
      process.env.NEXT_PUBLIC_SENTINEL_KEY = "snt_live_test";
      expect(getTelemetryConfig().enabled).toBe(true);

      process.env.NEXT_PUBLIC_SENTINEL_ENABLED = "false";
      expect(getTelemetryConfig().enabled).toBe(false);
    } finally {
      if (origProj === undefined) delete process.env.NEXT_PUBLIC_SENTINEL_PROJECT_ID;
      else process.env.NEXT_PUBLIC_SENTINEL_PROJECT_ID = origProj;
      if (origKey === undefined) delete process.env.NEXT_PUBLIC_SENTINEL_KEY;
      else process.env.NEXT_PUBLIC_SENTINEL_KEY = origKey;
      if (origEnabled === undefined) delete process.env.NEXT_PUBLIC_SENTINEL_ENABLED;
      else process.env.NEXT_PUBLIC_SENTINEL_ENABLED = origEnabled;
    }
  });
});
