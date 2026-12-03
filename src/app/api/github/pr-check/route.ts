import { NextResponse } from "next/server";
import { enforceRbac } from "@/lib/auth/rbac";
import { CodeQualityAnalyzer } from "@/lib/sonar/codeQualityAnalyzer";
import { recordAuditEvent } from "@/lib/audit/auditLogger";
import { parseJsonBody } from "@/lib/api/apiResponse";

interface FilePayload {
  filename: string;
  content: string;
  language?: string;
}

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
  commitSha: string;
  pullRequest: number;
  repo: string;
  totalBlockers: number;
  totalCriticals: number;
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
    ? "**`Sonar Quality Gate: PASSED`**"
    : "**`Sonar Quality Gate: FAILED (Action Required)`**";

  let md = `## ${gateIcon} Veydris SAST Security Review\n\n`;
  md += `${gateBadge} for commit \`${params.commitSha.slice(0, 7)}\` on PR #${params.pullRequest} in \`${params.repo}\`.\n\n`;

  md += `### 📊 Summary Metrics\n\n`;
  md += `| Metric | Count | Quality Gate Threshold |\n`;
  md += `| :--- | :--- | :--- |\n`;
  md += `| **Blocker Vulnerabilities** | **${params.totalBlockers}** | 0 allowed |\n`;
  md += `| **Critical Security Issues** | **${params.totalCriticals}** | 0 allowed |\n`;
  md += `| **Bugs** | **${params.totalBugs}** | Warning if > 0 |\n`;
  md += `| **Code Smells** | **${params.totalSmells}** | Informational |\n`;
  md += `| **Technical Debt** | **${Math.round(params.totalDebtMin)} mins** | Keep under 60 mins |\n\n`;

  if (params.allIssues.length > 0) {
    md += `### ⚠️ Detected Findings & Remediation\n\n`;
    md += `| File | Line | Rule | Severity | Issue & Fix |\n`;
    md += `| :--- | :--- | :--- | :--- | :--- |\n`;
    for (const i of params.allIssues) {
      const sevBadge = formatSeverityBadge(i.severity);
      md += `| \`${i.filename}\` | L${i.line} | \`${i.ruleId}\` | ${sevBadge} | **${i.title}**<br/>${i.message}<br/>*Fix:* \`${i.remediation}\` |\n`;
    }
    md += `\n> [!WARNING]\n`;
    md += `> Blocker or Critical security vulnerabilities must be resolved before this PR can be merged.\n`;
  } else {
    md += `### 🎉 Zero Security Defects Detected\n\n`;
    md += `All automated SAST patterns and OWASP Top 10 rules passed cleanly on modified files.\n`;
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

function validatePrFilesPayload(files: unknown): NextResponse | null {
  if (!Array.isArray(files) || files.length === 0) {
    return NextResponse.json(
      { error: "Invalid payload: 'files' array is required and must not be empty." },
      { status: 400 }
    );
  }
  if (files.length > 50) {
    return NextResponse.json(
      { error: "Payload exceeds maximum of 50 files per PR review." },
      { status: 413 }
    );
  }
  for (const f of files as FilePayload[]) {
    if (typeof f?.content === "string" && f.content.length > 500_000) {
      return NextResponse.json(
        { error: `File '${String(f.filename || "unknown")}' exceeds 500KB limit.` },
        { status: 413 }
      );
    }
  }
  return null;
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
    if (!f.filename || typeof f.content !== "string") continue;
    const lang = f.language || detectLanguage(f.filename);
    const report = CodeQualityAnalyzer.analyzeCode(f.content, f.filename, lang);

    for (const issue of report.issues) {
      if (issue.severity === "BLOCKER") totalBlockers++;
      if (issue.severity === "CRITICAL") totalCriticals++;
      if (issue.category === "VULNERABILITY") totalVulns++;
      if (issue.category === "BUG") totalBugs++;
      if (issue.category === "CODE_SMELL") totalSmells++;
      totalDebtMin += issue.effortMin || 0;
    }

    fileResults.push({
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
    });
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

    const parsedBody = await parseJsonBody<Record<string, unknown>>(req);
    if (!parsedBody.ok) return parsedBody.response;
    const raw = parsedBody.data;
    const repo = typeof raw.repo === "string" && raw.repo.trim() ? raw.repo : "repository";
    const pullRequest = typeof raw.pullRequest === "number" ? raw.pullRequest : 1;
    const commitSha = typeof raw.commitSha === "string" && raw.commitSha.trim() ? raw.commitSha : "HEAD";

    const validationError = validatePrFilesPayload(raw.files);
    if (validationError) return validationError;

    const {
      fileResults,
      totalBlockers,
      totalCriticals,
      totalVulns,
      totalBugs,
      totalSmells,
      totalDebtMin,
    } = evaluatePrFiles(raw.files as FilePayload[]);

    const overallGatePassed = totalBlockers === 0 && totalCriticals === 0 && totalVulns === 0;
    const gateStatus = overallGatePassed ? "PASSED" : "FAILED";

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
      targetName: repo,
      severity: overallGatePassed ? "INFO" : "WARNING",
      details: {
        pullRequest,
        commitSha,
        qualityGate: gateStatus,
        totalIssues: allIssues.length,
        blockers: totalBlockers,
      },
    });

    return NextResponse.json({
      success: true,
      repo,
      pullRequest,
      commitSha,
      qualityGate: gateStatus,
      summary: {
        filesAnalyzed: fileResults.length,
        totalIssues: allIssues.length,
        blockers: totalBlockers,
        criticals: totalCriticals,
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
