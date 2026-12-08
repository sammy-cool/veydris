import { CodeQualityAnalyzer, evaluateQualityGate } from "./codeQualityAnalyzer";
import {
  CodeQualityReport,
  QualityGateCondition,
  QualityGateStatus,
  SonarRating,
  computeSecurityRating,
  computeReliabilityRating,
  computeMaintainabilityRating,
  computeHotspotsRating,
} from "./types";

export interface SourceFilePayload {
  path: string;
  content: string;
  language?: string;
}

export interface BatchAnalysisReport {
  projectName: string;
  totalFiles: number;
  totalLinesOfCode: number;
  totalCommentLines: number;
  totalBlankLines: number;
  averageCyclomaticComplexity: number;
  maxCyclomaticComplexity: number;
  totalTechnicalDebtMin: number;
  projectTechnicalDebtRatio: number;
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
  fileReports: CodeQualityReport[];
}

export class BatchCodeQualityAnalyzer {
  public static analyzeProject(
    files: SourceFilePayload[],
    projectName: string = "Project Workspace"
  ): BatchAnalysisReport {
    if (!files || files.length === 0) {
      throw new Error("No source files provided for batch analysis.");
    }

    const fileReports: CodeQualityReport[] = [];

    let totalLoc = 0;
    let totalComments = 0;
    let totalBlank = 0;
    let totalComplexity = 0;
    let maxComplexity = 0;
    let totalDebtMin = 0;

    let totalBugs = 0;
    let totalVulns = 0;
    let totalSmells = 0;
    let totalHotspots = 0;
    let totalBlockers = 0;
    let totalCriticals = 0;

    const LANGUAGE_BY_EXT: Record<string, string> = {
      py: "python",
      go: "go",
      java: "java",
      sh: "bash",
      bash: "bash",
      yaml: "yaml",
      yml: "yaml",
      rb: "ruby",
      toml: "toml",
      dockerfile: "dockerfile",
    };

    for (const f of files) {
      const lowerPath = f.path.toLowerCase();
      const baseName = lowerPath.split("/").pop() || "";
      const ext = baseName.includes(".") ? baseName.split(".").pop() || "ts" : "";
      let inferredLang = f.language;
      if (!inferredLang) {
        if (baseName.includes("dockerfile") || baseName.includes("containerfile")) {
          inferredLang = "dockerfile";
        } else {
          inferredLang = LANGUAGE_BY_EXT[ext] ?? "typescript";
        }
      }

      const rep = CodeQualityAnalyzer.analyzeCode(f.content, f.path, inferredLang);
      fileReports.push(rep);

      totalLoc += rep.linesOfCode;
      totalComments += rep.commentLines;
      totalBlank += rep.blankLines;
      totalComplexity += rep.cyclomaticComplexity;
      if (rep.cyclomaticComplexity > maxComplexity) {
        maxComplexity = rep.cyclomaticComplexity;
      }
      totalDebtMin += rep.technicalDebtMin;

      totalBugs += rep.counts.bugs;
      totalVulns += rep.counts.vulnerabilities;
      totalSmells += rep.counts.codeSmells;
      totalHotspots += rep.counts.securityHotspots;
      totalBlockers += rep.counts.blockerCount;
      totalCriticals += rep.counts.criticalCount;
    }

    const avgComplexity = Number((totalComplexity / Math.max(1, files.length)).toFixed(1));
    const estimatedDevEffortMin = Math.max(60, totalLoc * 30);
    const projectDebtRatio = Number(((totalDebtMin / estimatedDevEffortMin) * 100).toFixed(1));

    // Ratings
    const securityRating: SonarRating = computeSecurityRating(totalVulns, totalBlockers, totalCriticals);
    const reliabilityRating: SonarRating = computeReliabilityRating(totalBugs);
    const maintainabilityRating: SonarRating = computeMaintainabilityRating(projectDebtRatio);
    const hotspotsRating: SonarRating = computeHotspotsRating(totalHotspots);

    const { qualityGateConditions, qualityGate } = evaluateQualityGate({
      blockerCount: totalBlockers,
      criticalCount: totalCriticals,
      bugsCount: totalBugs,
      technicalDebtRatio: projectDebtRatio,
      labels: {
        blocker: "Blocker Vulnerabilities",
        critical: "Critical Vulnerabilities",
        bugs: "Reliability Bugs",
        debtRatio: "Project Technical Debt Ratio",
      },
    });

    return {
      projectName,
      totalFiles: files.length,
      totalLinesOfCode: totalLoc,
      totalCommentLines: totalComments,
      totalBlankLines: totalBlank,
      averageCyclomaticComplexity: avgComplexity,
      maxCyclomaticComplexity: maxComplexity,
      totalTechnicalDebtMin: totalDebtMin,
      projectTechnicalDebtRatio: projectDebtRatio,
      qualityGate,
      qualityGateConditions,
      ratings: {
        security: securityRating,
        reliability: reliabilityRating,
        maintainability: maintainabilityRating,
        hotspots: hotspotsRating,
      },
      counts: {
        bugs: totalBugs,
        vulnerabilities: totalVulns,
        codeSmells: totalSmells,
        securityHotspots: totalHotspots,
        totalIssues: totalBugs + totalVulns + totalSmells + totalHotspots,
        blockerCount: totalBlockers,
        criticalCount: totalCriticals,
      },
      fileReports,
    };
  }
}
