import { CodeQualityReport, CodeIssue } from "./types";
import { BRAND } from "@/config/brand";
import { BatchAnalysisReport } from "./batchAnalyzer";

export type SarifRuleLevel = "error" | "warning" | "note";

export interface SarifDocument {
  $schema: string;
  version: string;
  runs: {
    tool: {
      driver: {
        name: string;
        version: string;
        informationUri: string;
        rules: {
          id: string;
          name: string;
          shortDescription: { text: string };
          fullDescription: { text: string };
          defaultConfiguration: { level: SarifRuleLevel };
          helpUri?: string;
          properties?: {
            tags: string[];
            cwe?: string;
          };
        }[];
      };
    };
    results: {
      ruleId: string;
      level: SarifRuleLevel;
      message: { text: string };
      locations: {
        physicalLocation: {
          artifactLocation: { uri: string };
          region: {
            startLine: number;
            startColumn: number;
            snippet?: { text: string };
          };
        };
      }[];
      properties?: {
        category: string;
        severity: string;
        cweId?: string;
        effortMinutes: number;
        remediation: string;
      };
    }[];
  }[];
}

export interface SonarGenericIssue {
  engineId: string;
  ruleId: string;
  severity: "BLOCKER" | "CRITICAL" | "MAJOR" | "MINOR" | "INFO";
  type: "VULNERABILITY" | "BUG" | "CODE_SMELL" | "SECURITY_HOTSPOT";
  primaryLocation: {
    message: string;
    filePath: string;
    textRange?: {
      startLine: number;
      endLine: number;
      startOffset?: number;
      endOffset?: number;
    };
  };
  effortMinutes?: number;
}

export interface SonarGenericIssuesDocument {
  issues: SonarGenericIssue[];
}

function mapSeverityToSarifLevel(severity: string): SarifRuleLevel {
  if (severity === "BLOCKER" || severity === "CRITICAL") return "error";
  if (severity === "MAJOR") return "warning";
  return "note";
}

function mapCategoryToExternalType(category: string): "SECURITY_HOTSPOT" | "VULNERABILITY" | "BUG" | "CODE_SMELL" {
  if (category === "SECURITY_HOTSPOT") return "SECURITY_HOTSPOT";
  if (category === "VULNERABILITY") return "VULNERABILITY";
  if (category === "BUG") return "BUG";
  return "CODE_SMELL";
}

export class SarifExporter {
  /**
   * Helper to collect all issues from either a single CodeQualityReport or a BatchAnalysisReport.
   */
  private static extractIssues(
    report: CodeQualityReport | BatchAnalysisReport
  ): { defaultFileName: string; issues: CodeIssue[] } {
    if ("fileReports" in report) {
      // BatchAnalysisReport
      const allIssues: CodeIssue[] = [];
      for (const fr of report.fileReports) {
        for (const iss of fr.issues) {
          allIssues.push({
            ...iss,
            filePath: iss.filePath || fr.fileName,
          });
        }
      }
      return { defaultFileName: report.projectName, issues: allIssues };
    } else {
      // Single CodeQualityReport
      const issues = report.issues.map((i) => ({
        ...i,
        filePath: i.filePath || report.fileName,
      }));
      return { defaultFileName: report.fileName, issues };
    }
  }

  /**
   * Exports code quality issues to standard OASIS SARIF v2.1.0 format.
   * Compatible with GitHub Code Scanning, SonarQube, VS Code SARIF viewer, etc.
   */
  public static exportToSarif(
    report: CodeQualityReport | BatchAnalysisReport
  ): SarifDocument {
    const { defaultFileName, issues } = this.extractIssues(report);

    // Build unique rule definitions
    const ruleMap = new Map<
      string,
      {
        id: string;
        name: string;
        shortDescription: { text: string };
        fullDescription: { text: string };
        defaultConfiguration: { level: SarifRuleLevel };
        helpUri?: string;
        properties?: { tags: string[]; cwe?: string };
      }
    >();

    for (const issue of issues) {
      if (!ruleMap.has(issue.ruleId)) {
        const level: SarifRuleLevel = mapSeverityToSarifLevel(issue.severity);

        const tags: string[] = ["sast", "veydris"];
        if (issue.category === "VULNERABILITY") tags.push("security", "vulnerability");
        else if (issue.category === "SECURITY_HOTSPOT") tags.push("security", "hotspot");
        else if (issue.category === "BUG") tags.push("reliability", "bug");
        else tags.push("maintainability", "code-smell");

        if (issue.cweId) tags.push(issue.cweId.toLowerCase());

        ruleMap.set(issue.ruleId, {
          id: issue.ruleId,
          name: issue.title,
          shortDescription: { text: issue.title },
          fullDescription: { text: issue.remediation },
          defaultConfiguration: { level },
          helpUri: `https://rules.sonarsource.com/typescript/RSPEC-${issue.ruleId.replace(
            /\D/g,
            ""
          )}`,
          properties: {
            tags,
            cwe: issue.cweId,
          },
        });
      }
    }

    // Build SARIF results
    const results = issues.map((issue) => {
      const level = mapSeverityToSarifLevel(issue.severity);

      const uri = issue.filePath || defaultFileName;

      return {
        ruleId: issue.ruleId,
        level,
        message: { text: issue.message },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri },
              region: {
                startLine: Math.max(1, issue.line),
                startColumn: Math.max(1, issue.column || 1),
                snippet: issue.snippet ? { text: issue.snippet } : undefined,
              },
            },
          },
        ],
        properties: {
          category: issue.category,
          severity: issue.severity,
          cweId: issue.cweId,
          effortMinutes: issue.effortMin,
          remediation: issue.remediation,
        },
      };
    });

    return {
      $schema:
        "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "Veydris SAST & Code Quality Engine",
              version: "1.0.0",
              informationUri: BRAND.githubRepoUrl,
              rules: Array.from(ruleMap.values()),
            },
          },
          results,
        },
      ],
    };
  }

  /**
   * Exports code quality issues to SonarQube Generic Issue Import JSON format.
   * Used with `sonar.externalIssuesReportPaths`.
   */
  public static exportToSonarGenericIssues(
    report: CodeQualityReport | BatchAnalysisReport
  ): SonarGenericIssuesDocument {
    const { defaultFileName, issues } = this.extractIssues(report);

    const sonarIssues: SonarGenericIssue[] = issues.map((issue) => {
      const filePath = issue.filePath || defaultFileName;
      const startLine = Math.max(1, issue.line);
      const startOffset = Math.max(0, (issue.column || 1) - 1);
      const snippetLength = issue.snippet ? Math.min(issue.snippet.length, 60) : 10;
      const endOffset = startOffset + snippetLength;

      return {
        engineId: "veydris-sast",
        ruleId: issue.ruleId,
        severity: issue.severity,
        type: mapCategoryToExternalType(issue.category),
        primaryLocation: {
          message: `${issue.title}: ${issue.message}`,
          filePath,
          textRange: {
            startLine,
            endLine: startLine,
            startOffset,
            endOffset,
          },
        },
        effortMinutes: issue.effortMin,
      };
    });

    return { issues: sonarIssues };
  }
}
