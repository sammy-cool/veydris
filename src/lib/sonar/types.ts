export type IssueCategory = "BUG" | "VULNERABILITY" | "CODE_SMELL" | "SECURITY_HOTSPOT";

export type IssueSeverity = "BLOCKER" | "CRITICAL" | "MAJOR" | "MINOR" | "INFO";

export type SonarRating = "A" | "B" | "C" | "D" | "E";

export type QualityGateStatus = "PASSED" | "FAILED";

export interface CodeIssue {
  id: string;
  category: IssueCategory;
  severity: IssueSeverity;
  ruleId: string;
  title: string;
  message: string;
  line: number;
  column?: number;
  snippet: string;
  filePath?: string;
  cweId?: string;
  effortMin: number;
  remediation: string;
}

export interface QualityGateCondition {
  metric: string;
  actual: string | number;
  threshold: string | number;
  passed: boolean;
}

export interface CodeQualityReport {
  fileName: string;
  language: string;
  linesOfCode: number;
  commentLines: number;
  blankLines: number;
  cyclomaticComplexity: number;
  cognitiveComplexity: number;
  technicalDebtMin: number;
  technicalDebtRatio: number;
  qualityGate: QualityGateStatus;
  qualityGateConditions: QualityGateCondition[];
  ratings: {
    security: SonarRating;
    reliability: SonarRating;
    maintainability: SonarRating;
    hotspots: SonarRating;
  };
  counts: {
    bugs: number;
    vulnerabilities: number;
    codeSmells: number;
    securityHotspots: number;
    totalIssues: number;
    blockerCount: number;
    criticalCount: number;
  };
  issues: CodeIssue[];
}

export function computeSecurityRating(totalVulns: number, totalBlockers: number, totalCriticals: number): SonarRating {
  if (totalVulns === 0) return "A";
  if (totalBlockers > 0) return "E";
  if (totalCriticals > 0) return "D";
  return "C";
}

export function computeReliabilityRating(totalBugs: number): SonarRating {
  if (totalBugs === 0) return "A";
  if (totalBugs > 5) return "E";
  if (totalBugs > 2) return "D";
  return "C";
}

export function computeMaintainabilityRating(debtRatio: number): SonarRating {
  if (debtRatio <= 5) return "A";
  if (debtRatio <= 10) return "B";
  if (debtRatio <= 20) return "C";
  if (debtRatio <= 50) return "D";
  return "E";
}

export function computeHotspotsRating(totalHotspots: number): SonarRating {
  if (totalHotspots === 0) return "A";
  if (totalHotspots > 3) return "D";
  return "C";
}
