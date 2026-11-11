import { NextResponse } from "next/server";
import { CodeQualityAnalyzer } from "@/lib/sonar/codeQualityAnalyzer";
import { recordAuditEvent } from "@/lib/audit/auditLogger";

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

/**
 * CI/CD & GitHub PR SAST Review Gate API:
 * Ingests Pull Request file changes, executes in-process SAST rules,
 * and produces ready-to-post GitHub Markdown review tables with pass/fail quality gates.
 */
export async function POST(req: Request) {
  try {
    const body = await req.json();
    const { repo = "repository", pullRequest = 1, commitSha = "HEAD", files } = body;

    if (!Array.isArray(files) || files.length === 0) {
      return NextResponse.json(
        { error: "Invalid payload: 'files' array is required and must not be empty." },
        { status: 400 }
      );
    }

    const fileResults: Array<{
      filename: string;
      language: string;
      linesOfCode: number;
      qualityGate: string;
      issuesCount: number;
      issues: Array<{
        ruleId: string;
        category: string;
        severity: string;
        title: string;
        message: string;
        line: number;
        effortMin: number;
        remediation: string;
      }>;
    }> = [];

    let totalBlockers = 0;
    let totalCriticals = 0;
    let totalVulns = 0;
    let totalBugs = 0;
    let totalSmells = 0;
    let totalDebtMin = 0;

    for (const f of files as FilePayload[]) {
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

    const overallGatePassed = totalBlockers === 0 && totalCriticals === 0 && totalVulns === 0;
    const gateStatus = overallGatePassed ? "PASSED" : "FAILED";

    // Build GitHub PR Markdown Comment
    const gateIcon = overallGatePassed ? "✅" : "❌";
    const gateBadge = overallGatePassed
      ? "**`Sonar Quality Gate: PASSED`**"
      : "**`Sonar Quality Gate: FAILED (Action Required)`**";

    let md = `## ${gateIcon} Veydris SAST Security Review\n\n`;
    md += `${gateBadge} for commit \`${commitSha.slice(0, 7)}\` on PR #${pullRequest} in \`${repo}\`.\n\n`;

    md += `### 📊 Summary Metrics\n\n`;
    md += `| Metric | Count | Quality Gate Threshold |\n`;
    md += `| :--- | :--- | :--- |\n`;
    md += `| **Blocker Vulnerabilities** | **${totalBlockers}** | 0 allowed |\n`;
    md += `| **Critical Security Issues** | **${totalCriticals}** | 0 allowed |\n`;
    md += `| **Bugs** | **${totalBugs}** | Warning if > 0 |\n`;
    md += `| **Code Smells** | **${totalSmells}** | Informational |\n`;
    md += `| **Technical Debt** | **${Math.round(totalDebtMin)} mins** | Keep under 60 mins |\n\n`;

    const allIssues = fileResults.flatMap((f) =>
      f.issues.map((issue) => ({ filename: f.filename, ...issue }))
    );

    if (allIssues.length > 0) {
      md += `### ⚠️ Detected Findings & Remediation\n\n`;
      md += `| File | Line | Rule | Severity | Issue & Fix |\n`;
      md += `| :--- | :--- | :--- | :--- | :--- |\n`;
      for (const i of allIssues) {
        const sevBadge = i.severity === "BLOCKER" ? "🔴 BLOCKER" : i.severity === "CRITICAL" ? "🟠 CRITICAL" : i.severity;
        md += `| \`${i.filename}\` | L${i.line} | \`${i.ruleId}\` | ${sevBadge} | **${i.title}**<br/>${i.message}<br/>*Fix:* \`${i.remediation}\` |\n`;
      }
      md += `\n> [!WARNING]\n`;
      md += `> Blocker or Critical security vulnerabilities must be resolved before this PR can be merged.\n`;
    } else {
      md += `### 🎉 Zero Security Defects Detected\n\n`;
      md += `All automated SAST patterns and OWASP Top 10 rules passed cleanly on modified files.\n`;
    }

    // Record Audit Event
    await recordAuditEvent({
      actor: "GitHub CI/CD Actions",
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
  } catch (error: unknown) {
    return NextResponse.json(
      { error: "Failed to perform PR SAST review", details: (error as Error).message },
      { status: 500 }
    );
  }
}
