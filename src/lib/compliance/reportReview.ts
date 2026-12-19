import type { ComplianceFrameworkResult, ControlReviewStatus } from "./complianceEngine";

interface ReviewControl {
  id: string;
  name: string;
  status: ControlReviewStatus;
  note: string;
}

export interface ComplianceFrameworkReport {
  id: string;
  name: string;
  status: "Review required" | "Not assessed";
  complianceScore: null;
  passingControls: number;
  totalControls: number;
  reviewRequiredCount: number;
  notAssessedCount: number;
  description: string;
  controls: ReviewControl[];
}

function summarizeReview(id: string, name: string, description: string, controls: ReviewControl[]): ComplianceFrameworkReport {
  const reviewRequiredCount = controls.filter((control) => control.status === "REVIEW_REQUIRED").length;
  return {
    id, name, description, controls,
    status: reviewRequiredCount ? "Review required" : "Not assessed",
    complianceScore: null,
    passingControls: 0,
    totalControls: controls.length,
    reviewRequiredCount,
    notAssessedCount: controls.length - reviewRequiredCount,
  };
}

function risk(id: string, name: string, matched: boolean, note: string): ReviewControl {
  return {
    id, name,
    status: matched ? "REVIEW_REQUIRED" : "NOT_ASSESSED",
    note: matched ? note : "No matching recorded signal; risk not assessed.",
  };
}

export function buildOwaspFramework(signals: {
  exposure: boolean;
  cryptoFailure: boolean;
  injection: boolean;
  misconfig: boolean;
  authFailure: boolean;
  supplyChainRisk: boolean;
}): ComplianceFrameworkReport {
  return summarizeReview("owasp", "OWASP Top 10 (2021 legacy mapping)",
    "Selected heuristic risk associations, not a control assessment or the current 2025 taxonomy.", [
      risk("A01", "Broken Access Control", signals.exposure, "Recorded exposure signal; verify access controls."),
      risk("A02", "Cryptographic Failures", signals.cryptoFailure, "Recorded TLS concern; verify current transport security."),
      risk("A03", "Injection", signals.injection, "Recorded injection-related finding; investigate."),
      risk("A04", "Insecure Design", false, ""),
      risk("A05", "Security Misconfiguration", signals.misconfig, "Recorded configuration-related finding; investigate."),
      risk("A06", "Vulnerable & Outdated Components", signals.supplyChainRisk, "Recorded dependency, CVE or SBOM / SCA signal; verify relevance."),
      risk("A07", "Identification & Authentication Failures", signals.authFailure, "Recorded authentication-related finding; investigate."),
      risk("A08", "Software & Data Integrity Failures", false, ""),
      risk("A09", "Security Logging & Monitoring Failures", false, ""),
      risk("A10", "Server-Side Request Forgery (SSRF)", false, ""),
    ]);
}

export function toReportFramework(id: string, description: string, result: ComplianceFrameworkResult): ComplianceFrameworkReport {
  return summarizeReview(id, result.name, description, result.controls.map((control) => ({
    id: control.code,
    name: control.title,
    status: control.status,
    note: control.linkedVulnerabilities.length > 0
      ? `${control.linkedVulnerabilities.length} matching active record(s): ${control.linkedVulnerabilities[0].title}. Verify provenance and applicability.`
      : "No matching active record; control not assessed.",
  })));
}
