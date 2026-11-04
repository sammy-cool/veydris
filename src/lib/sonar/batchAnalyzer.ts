import { CodeQualityAnalyzer } from "./codeQualityAnalyzer";
import { CodeQualityReport, QualityGateCondition, QualityGateStatus, SonarRating } from "./types";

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

    for (const f of files) {
      const ext = f.path.split(".").pop()?.toLowerCase() || "ts";
      let inferredLang = f.language;
      if (!inferredLang) {
        if (ext === "py") inferredLang = "python";
        else if (ext === "go") inferredLang = "go";
        else if (ext === "java") inferredLang = "java";
        else if (ext === "sh" || ext === "bash") inferredLang = "bash";
        else inferredLang = "typescript";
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
    const securityRating: SonarRating =
      totalVulns === 0 ? "A" : totalBlockers > 0 ? "E" : totalCriticals > 0 ? "D" : "C";

    const reliabilityRating: SonarRating =
      totalBugs === 0 ? "A" : totalBugs > 5 ? "E" : totalBugs > 2 ? "D" : "C";

    const maintainabilityRating: SonarRating =
      projectDebtRatio <= 5 ? "A" : projectDebtRatio <= 10 ? "B" : projectDebtRatio <= 20 ? "C" : projectDebtRatio <= 50 ? "D" : "E";

    const hotspotsRating: SonarRating =
      totalHotspots === 0 ? "A" : totalHotspots > 3 ? "D" : "C";

    const qualityGateConditions: QualityGateCondition[] = [
      {
        metric: "Blocker Vulnerabilities",
        actual: totalBlockers,
        threshold: 0,
        passed: totalBlockers === 0,
      },
      {
        metric: "Critical Vulnerabilities",
        actual: totalCriticals,
        threshold: 0,
        passed: totalCriticals === 0,
      },
      {
        metric: "Reliability Bugs",
        actual: totalBugs,
        threshold: 0,
        passed: totalBugs === 0,
      },
      {
        metric: "Project Technical Debt Ratio",
        actual: `${projectDebtRatio}%`,
        threshold: "5.0%",
        passed: projectDebtRatio <= 5.0,
      },
    ];

    const qualityGate: QualityGateStatus = qualityGateConditions.every((c) => c.passed)
      ? "PASSED"
      : "FAILED";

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
