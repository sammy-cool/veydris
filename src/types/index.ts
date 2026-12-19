export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

export type VulnerabilityStatus = "OPEN" | "IN_REVIEW" | "RESOLVED" | "FALSE_POSITIVE";

export type ScanProfile = "FAST_RECON" | "OWASP_TOP_10" | "FULL_DAST" | "SSL_AUDIT";

export type ScanStatus = "QUEUED" | "RUNNING" | "COMPLETED" | "SIMULATED" | "FAILED";

export type Environment = "production" | "staging" | "development";

export type ComplianceFramework = "OWASP_TOP_10" | "SOC_2" | "ISO_27001";

export interface TargetDto {
  id: string;
  workspaceId?: string;
  name: string;
  url: string;
  environment: Environment;
  securityScore: number;
  sslStatus: "Valid" | "Expiring" | "Invalid" | "None" | "Unreachable" | "Unassessed";
  lastScannedAt: string | null;
  createdAt: string;
  _count?: {
    vulnerabilities: number;
    scanJobs: number;
    codeAnalyses?: number;
  };
  codeAnalyses?: {
    id: string;
    qualityGate: string;
    securityRating: string;
    reliabilityRating: string;
    maintainabilityRating: string;
    hotspotsRating: string;
    technicalDebtMin: number;
    bugsCount: number;
    vulnsCount: number;
    smellsCount: number;
    analyzedAt: string;
  }[];
}

export interface VulnerabilityDto {
  id: string;
  targetId: string;
  targetName?: string;
  targetUrl?: string;
  scanJobId?: string | null;
  title: string;
  severity: Severity;
  cveId?: string | null;
  cweId?: string | null;
  cvssScore: number;
  status: VulnerabilityStatus;
  affectedUrl: string;
  httpMethod: string;
  parameter?: string | null;
  description: string;
  proofOfConcept?: string | null;
  remediation?: string | null;
  cisaKev?: boolean;
  kevDueDate?: string | null;
  detectedAt: string;
  resolvedAt?: string | null;
}

export interface ScanJobDto {
  id: string;
  targetId: string;
  targetName?: string;
  targetUrl?: string;
  profile: ScanProfile;
  status: ScanStatus;
  findingsCount: number;
  durationSec: number;
  logs: string[];
  startedAt?: string | null;
  completedAt?: string | null;
  createdAt: string;
}

export interface CodeQualityStatsDto {
  totalAudits: number;
  passedGates: number;
  failedGates: number;
  qualityGatePassRate: number | null;
  totalLinesOfCode: number;
  totalTechnicalDebtMinutes: number;
  totalVulnerabilities: number;
  totalBugs: number;
  totalSmells: number;
  totalHotspots: number;
  overallGateStatus: "PASSED" | "FAILED" | "NOT_CONFIGURED";
}

export interface DashboardStatsDto {
  totalTargets: number;
  activeVulnerabilities: number;
  criticalVulnerabilities: number;
  highVulnerabilities: number;
  mediumVulnerabilities: number;
  lowVulnerabilities: number;
  securityPostureScore: number | null;
  unassessedTargets?: number;
  resolvedIssues: number;
  severityBreakdown: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
  postureTrends: {
    date: string;
    score: number;
    openIssues: number;
    resolvedIssues: number;
  }[];
  codeQuality?: CodeQualityStatsDto;
  scopedTarget?: {
    id: string;
    name: string;
    url: string;
  } | null;
}

export interface ComplianceAuditDto {
  id: string;
  targetId: string;
  framework: ComplianceFramework;
  scorePercentage: number;
  passingControls: number;
  totalControls: number;
  checklist: {
    id: string;
    title: string;
    status: "PASS" | "FAIL" | "WARN";
    details: string;
  }[];
  auditedAt: string;
}
