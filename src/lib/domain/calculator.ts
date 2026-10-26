import { Severity, VulnerabilityStatus } from "@/types";

export interface VulnSummary {
  severity: Severity;
  status: VulnerabilityStatus;
}

/**
 * Calculates a 0-100 Security Posture Score based on active vulnerabilities.
 * A target starts at 100 points. Points are deducted based on severity:
 * - Critical: 25 points
 * - High: 15 points
 * - Medium: 5 points
 * - Low: 1 point
 * - Info: 0 points
 * Only OPEN or IN_REVIEW vulnerabilities are counted against the score.
 */
export function calculateSecurityScore(vulnerabilities: VulnSummary[]): number {
  let penalty = 0;

  for (const v of vulnerabilities) {
    if (v.status === "RESOLVED" || v.status === "FALSE_POSITIVE") {
      continue;
    }

    switch (v.severity) {
      case "CRITICAL":
        penalty += 25;
        break;
      case "HIGH":
        penalty += 15;
        break;
      case "MEDIUM":
        penalty += 5;
        break;
      case "LOW":
        penalty += 1;
        break;
      case "INFO":
      default:
        break;
    }
  }

  const score = Math.max(0, 100 - penalty);
  return Math.round(score);
}

/**
 * Returns a letter grade corresponding to the numeric score.
 */
export function getScoreGrade(score: number): "A" | "B" | "C" | "D" | "F" {
  if (score >= 90) return "A";
  if (score >= 80) return "B";
  if (score >= 70) return "C";
  if (score >= 60) return "D";
  return "F";
}

/**
 * Formats duration in seconds into human-readable strings (e.g., "1m 45s" or "32s").
 */
export function formatDuration(seconds: number): string {
  if (seconds < 60) {
    return `${seconds}s`;
  }
  const mins = Math.floor(seconds / 60);
  const secs = seconds % 60;
  return `${mins}m ${secs}s`;
}
