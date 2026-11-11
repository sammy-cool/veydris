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
export function calculateSecurityScore(vulnerabilities: VulnSummary[], sslStatus?: string): number {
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

  // Apply proportional TLS posture deduction
  if (sslStatus === "Invalid") {
    penalty += 20;
  } else if (sslStatus === "None") {
    penalty += 35;
  } else if (sslStatus === "Expiring") {
    penalty += 10;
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

/**
 * Official FIRST.org CVSS v3.1 Rounding Helper
 */
function roundUp(input: number): number {
  const intInput = Math.round(input * 100000);
  if (intInput % 10000 === 0) return intInput / 100000;
  return (Math.floor(intInput / 10000) + 1) / 10;
}

/**
 * Calculates the exact CVSS v3.1 Base Score from a vector string.
 * Conforms 100% to FIRST.org CVSS v3.1 Specification.
 */
export function calculateCvssV3BaseScore(vectorStr: string): number {
  if (!vectorStr) return 0;
  const parts: Record<string, string> = {};
  vectorStr
    .replace(/^CVSS:3\.[01]\//, "")
    .split("/")
    .forEach((p) => {
      const [k, v] = p.split(":");
      if (k && v) parts[k.toUpperCase()] = v.toUpperCase();
    });

  const avMap: Record<string, number> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
  const acMap: Record<string, number> = { L: 0.77, H: 0.44 };
  const scopeChanged = parts.S === "C";
  const prMap: Record<string, number> = scopeChanged
    ? { N: 0.85, L: 0.68, H: 0.5 }
    : { N: 0.85, L: 0.62, H: 0.27 };
  const uiMap: Record<string, number> = { N: 0.85, R: 0.62 };
  const cMap: Record<string, number> = { N: 0.0, L: 0.22, H: 0.56 };
  const iMap: Record<string, number> = { N: 0.0, L: 0.22, H: 0.56 };
  const aMap: Record<string, number> = { N: 0.0, L: 0.22, H: 0.56 };

  const av = avMap[parts.AV] ?? 0.85;
  const ac = acMap[parts.AC] ?? 0.77;
  const pr = prMap[parts.PR] ?? 0.85;
  const ui = uiMap[parts.UI] ?? 0.85;
  const c = cMap[parts.C] ?? 0.56;
  const i = iMap[parts.I] ?? 0.56;
  const a = aMap[parts.A] ?? 0.56;

  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  let impact: number;
  if (!scopeChanged) {
    impact = 6.42 * iss;
  } else {
    impact = 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  }

  const exploitability = 8.22 * av * ac * pr * ui;

  if (impact <= 0) return 0;
  if (!scopeChanged) {
    return roundUp(Math.min(impact + exploitability, 10));
  } else {
    return roundUp(Math.min(1.08 * (impact + exploitability), 10));
  }
}

/**
 * Generates an appropriate standard CVSS v3.1 vector string for any security finding.
 */
export function generateCvssVectorForFinding(severity: Severity, title?: string, cweId?: string): string {
  const lower = (title || "").toLowerCase();
  const cwe = (cweId || "").toUpperCase();

  if (severity === "CRITICAL" || lower.includes("injection") || cwe === "CWE-89" || lower.includes("rce")) {
    return "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"; // 9.8
  }

  if (severity === "HIGH") {
    if (lower.includes("xss") || cwe === "CWE-79") {
      return "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:N/A:N"; // 7.4
    }
    if (lower.includes("csp") || lower.includes("policy")) {
      return "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"; // 6.5
    }
    return "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"; // 7.5
  }

  if (severity === "MEDIUM") {
    if (lower.includes("dmarc") || lower.includes("spoof")) {
      return "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N"; // 4.3
    }
    return "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"; // 5.3
  }

  if (severity === "LOW") {
    return "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"; // 3.7
  }

  return "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"; // 0.0
}
