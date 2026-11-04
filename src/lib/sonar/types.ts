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
