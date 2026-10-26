import { describe, it, expect } from "vitest";
import { calculateSecurityScore, getScoreGrade, formatDuration } from "@/lib/domain/calculator";

describe("Domain: calculateSecurityScore", () => {
  it("should return 100 for zero vulnerabilities", () => {
    const score = calculateSecurityScore([]);
    expect(score).toBe(100);
    expect(getScoreGrade(score)).toBe("A");
  });

  it("should deduct 25 points for CRITICAL vulnerabilities", () => {
    const score = calculateSecurityScore([
      { severity: "CRITICAL", status: "OPEN" },
    ]);
    expect(score).toBe(75);
    expect(getScoreGrade(score)).toBe("C");
  });

  it("should deduct 15 for HIGH, 5 for MEDIUM, 1 for LOW", () => {
    const score = calculateSecurityScore([
      { severity: "HIGH", status: "OPEN" },
      { severity: "MEDIUM", status: "IN_REVIEW" },
      { severity: "LOW", status: "OPEN" },
    ]);
    // 100 - (15 + 5 + 1) = 79
    expect(score).toBe(79);
    expect(getScoreGrade(score)).toBe("C");
  });

  it("should ignore RESOLVED and FALSE_POSITIVE vulnerabilities", () => {
    const score = calculateSecurityScore([
      { severity: "CRITICAL", status: "RESOLVED" },
      { severity: "HIGH", status: "FALSE_POSITIVE" },
      { severity: "MEDIUM", status: "OPEN" },
    ]);
    // 100 - 5 = 95
    expect(score).toBe(95);
    expect(getScoreGrade(score)).toBe("A");
  });

  it("should not drop below 0 points", () => {
    const score = calculateSecurityScore([
      { severity: "CRITICAL", status: "OPEN" },
      { severity: "CRITICAL", status: "OPEN" },
      { severity: "CRITICAL", status: "OPEN" },
      { severity: "CRITICAL", status: "OPEN" },
      { severity: "CRITICAL", status: "OPEN" },
    ]);
    expect(score).toBe(0);
    expect(getScoreGrade(score)).toBe("F");
  });
});

describe("Domain: formatDuration", () => {
  it("formats seconds correctly", () => {
    expect(formatDuration(42)).toBe("42s");
    expect(formatDuration(65)).toBe("1m 5s");
    expect(formatDuration(180)).toBe("3m 0s");
  });
});
