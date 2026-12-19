import { SOURCE_JSON_BYTES } from "@/lib/api/boundedJson";
import { NextResponse } from "next/server";
import { z } from "zod";
import { enforceRbac } from "@/lib/auth/rbac";
import { localSecurityGate, markdownText, prEvidenceContext } from "@/lib/sonar/prReviewEvidence";
import { CodeQualityAnalyzer } from "@/lib/sonar/codeQualityAnalyzer";
import { recordAuditEvent } from "@/lib/audit/auditLogger";
import { parseJsonBody } from "@/lib/api/apiResponse";

const prFileSchema = z.object({
  filename: z.string().trim().min(1).max(300),
  content: z.string().max(500_000),
  language: z.string().trim().max(40).optional(),
});

const prCheckSchema = z.object({
  repo: z.string().trim().min(1).max(200).optional(),
  pullRequest: z.number().int().positive().max(10_000_000).optional(),
  commitSha: z.string().trim().min(1).max(64).optional(),
  files: z.array(prFileSchema).min(1).max(50),
});

type FilePayload = z.infer<typeof prFileSchema>;

function detectLanguage(filename: string): string {
  const ext = filename.split(".").pop()?.toLowerCase();
  switch (ext) {
    case "ts":
    case "tsx":
      return "typescript";
    case "js":
    case "jsx":
      return "javascript";
    case "py":
      return "python";
    case "go":
      return "go";
    case "java":
      return "java";
    case "php":
      return "php";
    default:
      return "typescript";
  }
}

function formatSeverityBadge(severity: string): string {
  if (severity === "BLOCKER") return "🔴 BLOCKER";
  if (severity === "CRITICAL") return "🟠 CRITICAL";
  return severity;
}

interface PrMarkdownParams {
  overallGatePassed: boolean;
  commitSha: string | null;
  pullRequest: number | null;
  repo: string | null;
  totalBlockers: number;
  totalCriticals: number;
  totalVulns: number;
  totalBugs: number;
  totalSmells: number;
  totalDebtMin: number;
  allIssues: Array<{
    filename: string;
    line: number;
    ruleId: string;
    severity: string;
    title: string;
    message: string;
    remediation: string;
  }>;
}

function generatePrMarkdown(params: PrMarkdownParams): string {
  const gateIcon = params.overallGatePassed ? "✅" : "❌";
  const gateBadge = params.overallGatePassed
    ? "**`Local SAST Quality Gate: PASSED`**"
    : "**`Local SAST Quality Gate: FAILED (Action Required)`**";

  let md = `## ${gateIcon} Veydris SAST Security Review\n\n`;
  md += `${gateBadge} for caller-supplied files.\n\n`;
  md += `Repository: ${markdownText(params.repo ?? "Not supplied")} · PR: ${params.pullRequest ?? "Not supplied"} · Revision: ${markdownText(params.commitSha ?? "Not supplied")}\n\n`;
  md += "Repository identity, revision and completeness are not independently verified. This local heuristic check is not a SonarQube result, security certification or merge approval.\n\n";

  md += `### 📊 Summary Metrics\n\n`;
  md += `| Metric | Count | Quality Gate Threshold |\n`;
  md += `| :--- | :--- | :--- |\n`;
  md += `| **Blocker matches** | **${params.totalBlockers}** | 0 allowed |\n`;
  md += `| **Critical matches** | **${params.totalCriticals}** | 0 allowed |\n`;
  md += `| **Vulnerability matches (all severities)** | **${params.totalVulns}** | 0 allowed |\n`;
  md += `| **Bugs** | **${params.totalBugs}** | Informational |\n`;
  md += `| **Code Smells** | **${params.totalSmells}** | Informational |\n`;
  md += `| **Estimated Technical Debt** | **${Math.round(params.totalDebtMin)} mins** | Informational |\n\n`;

  if (params.allIssues.length > 0) {
    md += `### ⚠️ Detected Findings & Remediation\n\n`;
    md += `| File | Line | Rule | Severity | Issue & Fix |\n`;
    md += `| :--- | :--- | :--- | :--- | :--- |\n`;
    for (const i of params.allIssues) {
      const sevBadge = formatSeverityBadge(i.severity);
      md += `| ${markdownText(i.filename)} | L${i.line} | ${markdownText(i.ruleId)} | ${sevBadge} | **${markdownText(i.title)}**<br/>${markdownText(i.message)}<br/>*Review suggestion:* ${markdownText(i.remediation)} |\n`;
    }
    md += `\n> [!WARNING]\n`;
    md += `> Review reported matches and apply your repository policy. This report cannot approve or block a merge itself.\n`;
  } else {
    md += `### No matches reported by the executed rules\n\n`;
    md += `No findings were reported for the supplied files. Unexamined code, runtime behavior and false negatives remain possible.\n`;
  }

  return md;
}

interface PrEvaluatedIssue {
  ruleId: string;
  category: string;
  severity: string;
  title: string;
  message: string;
  line: number;
  effortMin: number;
  remediation: string;
}

interface PrFileResult {
  filename: string;
  language: string;
  linesOfCode: number;
  qualityGate: string;
  issuesCount: number;
  issues: PrEvaluatedIssue[];
}

function validatePrFilesPayload(raw: Record<string, unknown>): {
  errorResponse?: NextResponse;
  payload?: z.infer<typeof prCheckSchema>;
} {
  if (!Array.isArray(raw.files) || raw.files.length === 0) {
    return {
      errorResponse: NextResponse.json(
        { error: "Invalid payload: 'files' array is required and must not be empty." },
        { status: 400 }
      ),
    };
  }
  if (raw.files.length > 50) {
    return {
      errorResponse: NextResponse.json(
        { error: "Payload exceeds maximum of 50 files per PR review." },
        { status: 413 }
      ),
    };
  }
  for (const f of raw.files as Array<Partial<FilePayload>>) {
    if (typeof f?.content === "string" && f.content.length > 500_000) {
      return {
        errorResponse: NextResponse.json(
          { error: `File '${String(f.filename || "unknown")}' exceeds 500KB limit.` },
          { status: 413 }
        ),
      };
    }
  }
  const parsed = prCheckSchema.safeParse(raw);
  if (!parsed.success) {
    return {
      errorResponse: NextResponse.json(
        { error: "Invalid PR payload", details: parsed.error.flatten().fieldErrors },
        { status: 400 }
      ),
    };
  }
  return { payload: parsed.data };
}

function evaluateSinglePrFile(f: FilePayload) {
  const lang = f.language || detectLanguage(f.filename);
  const report = CodeQualityAnalyzer.analyzeCode(f.content, f.filename, lang);
  let blockers = 0;
  let criticals = 0;
  let vulns = 0;
  let bugs = 0;
  let smells = 0;
  let debtMin = 0;

  for (const issue of report.issues) {
    if (issue.severity === "BLOCKER") blockers++;
    if (issue.severity === "CRITICAL") criticals++;
    if (issue.category === "VULNERABILITY") vulns++;
    if (issue.category === "BUG") bugs++;
    if (issue.category === "CODE_SMELL") smells++;
    debtMin += issue.effortMin || 0;
  }

  return {
    metrics: { blockers, criticals, vulns, bugs, smells, debtMin },
    fileResult: {
      filename: f.filename,
      language: lang,
      linesOfCode: report.linesOfCode,
      qualityGate: report.qualityGate,
      issuesCount: report.issues.length,
      issues: report.issues.map((i) => ({
        ruleId: i.ruleId,
        category: i.category,
        severity: i.severity,
        title: i.title,
        message: i.message,
        line: i.line,
        effortMin: i.effortMin,
        remediation: i.remediation,
      })),
    },
  };
}

function evaluatePrFiles(files: FilePayload[]) {
  const fileResults: PrFileResult[] = [];
  let totalBlockers = 0;
  let totalCriticals = 0;
  let totalVulns = 0;
  let totalBugs = 0;
  let totalSmells = 0;
  let totalDebtMin = 0;

  for (const f of files) {
    const { metrics, fileResult } = evaluateSinglePrFile(f);
    totalBlockers += metrics.blockers;
    totalCriticals += metrics.criticals;
    totalVulns += metrics.vulns;
    totalBugs += metrics.bugs;
    totalSmells += metrics.smells;
    totalDebtMin += metrics.debtMin;
    fileResults.push(fileResult);
  }

  return {
    fileResults,
    totalBlockers,
    totalCriticals,
    totalVulns,
    totalBugs,
    totalSmells,
    totalDebtMin,
  };
}

/**
 * CI/CD & GitHub PR SAST Review Gate API:
 * Ingests Pull Request file changes, executes in-process SAST rules,
 * and produces ready-to-post GitHub Markdown review tables with pass/fail quality gates.
 */
export async function POST(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const parsedBody = await parseJsonBody<Record<string, unknown>>(req, undefined, SOURCE_JSON_BYTES);
    if (!parsedBody.ok) return parsedBody.response;
    const validation = validatePrFilesPayload(parsedBody.data);
    if (validation.errorResponse || !validation.payload) {
      return validation.errorResponse!;
    }

    const context = prEvidenceContext(validation.payload.repo, validation.payload.pullRequest, validation.payload.commitSha);
    const { repo, pullRequest, commitSha } = context;
    const {
      fileResults,
      totalBlockers,
      totalCriticals,
      totalVulns,
      totalBugs,
      totalSmells,
      totalDebtMin,
    } = evaluatePrFiles(validation.payload.files);

    const gateStatus = localSecurityGate(totalBlockers, totalCriticals, totalVulns);
    const overallGatePassed = gateStatus === "PASSED";

    const allIssues = fileResults.flatMap((f) =>
      f.issues.map((issue) => ({ filename: f.filename, ...issue }))
    );

    const md = generatePrMarkdown({
      overallGatePassed,
      commitSha,
      pullRequest,
      repo,
      totalBlockers,
      totalCriticals,
      totalVulns,
      totalBugs,
      totalSmells,
      totalDebtMin,
      allIssues,
    });

    // Record Audit Event
    await recordAuditEvent({
      workspaceId: rbac.auth.workspaceId,
      actor: rbac.auth.userEmail || rbac.auth.keyName || "GitHub CI/CD Actions",
      action: "GITHUB_PR_SAST_CHECK",
      targetName: repo ?? "Unspecified repository",
      severity: overallGatePassed ? "INFO" : "WARNING",
      details: {
        pullRequest,
        commitSha,
        qualityGate: gateStatus,
        totalIssues: allIssues.length,
        blockers: totalBlockers,
        evidenceBasis: context.evidenceBasis,
        repositoryVerified: false,
      },
    });

    return NextResponse.json({
      success: true,
      ...context,
      qualityGate: gateStatus,
      summary: {
        filesAnalyzed: fileResults.length,
        totalIssues: allIssues.length,
        blockers: totalBlockers,
        criticals: totalCriticals,
        vulnerabilityMatches: totalVulns,
        bugs: totalBugs,
        codeSmells: totalSmells,
        technicalDebtMin: totalDebtMin,
      },
      fileResults,
      prCommentMarkdown: md,
    });
  } catch {
    return NextResponse.json(
      { error: "Failed to perform PR SAST review" },
      { status: 500 }
    );
  }
}
