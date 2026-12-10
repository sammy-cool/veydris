import { NextResponse } from "next/server";
import { BRAND } from "@/config/brand";
import { enforceRbac } from "@/lib/auth/rbac";
import { recordAuditEvent } from "@/lib/audit/auditLogger";
import { parseJsonBody } from "@/lib/api/apiResponse";

function readNonEmptyString(val: unknown, fallback: string): string {
  return typeof val === "string" && val.trim() ? val.trim() : fallback;
}

function buildUnifiedHotfixPatch(filePath: string, originalSnippet: string, remediationSnippet: string): string {
  const origLines = originalSnippet.split("\n");
  const remLines = remediationSnippet.split("\n");
  const lines = [
    `--- a/${filePath}`,
    `+++ b/${filePath}`,
    `@@ -1,${origLines.length} +1,${remLines.length} @@`,
    ...origLines.map((line) => `-${line}`),
    ...remLines.map((line) => `+${line}`),
  ];
  return `${lines.join("\n")}\n`;
}

export async function POST(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const parsedBody = await parseJsonBody<Record<string, unknown>>(req);
    if (!parsedBody.ok) return parsedBody.response;
    const raw = parsedBody.data;
    const vulnTitle = readNonEmptyString(raw.vulnTitle, "Security Vulnerability").replace(/[\r\n]/g, " ").slice(0, 300);
    const cweId = readNonEmptyString(raw.cweId, "CWE-SECURITY").replace(/[\r\n]/g, "").slice(0, 50);
    const filePath = readNonEmptyString(raw.filePath, "src/index.ts").slice(0, 500);
    if (filePath.includes("..") || filePath.startsWith("/") || /[\r\n]/.test(filePath)) {
      return NextResponse.json({ error: "Invalid filePath for hotfix patch" }, { status: 400 });
    }
    const originalSnippet = typeof raw.originalSnippet === "string" ? raw.originalSnippet.slice(0, 50_000) : "// Vulnerable code";
    const remediationSnippet = typeof raw.remediationSnippet === "string" ? raw.remediationSnippet.slice(0, 50_000) : "// Remediated secure code";
    const repo = readNonEmptyString(raw.repo, "owner/repository").replace(/[\r\n]/g, "").slice(0, 120);

    const timestamp = Date.now();
    const branchName = `veydris/hotfix-${cweId.toLowerCase().replace(/[^a-z0-9]/g, "-")}-${timestamp.toString().slice(-6)}`;
    const commitMessage = `fix(security): remediate ${cweId} - ${vulnTitle}`;
    const patch = buildUnifiedHotfixPatch(filePath, originalSnippet, remediationSnippet);

    const prTitle = `[Security Hotfix] Remediate ${vulnTitle} (${cweId})`;
    const prBody = `## 🛡️ ${BRAND.name} Automated Security Hotfix\n\n` +
      `### Vulnerability Details\n` +
      `- **Title:** ${vulnTitle}\n` +
      `- **CWE:** ${cweId}\n` +
      `- **Target File:** \`${filePath}\`\n\n` +
      `### Remediation Patch\n` +
      `\`\`\`diff\n${patch}\`\`\`\n\n` +
      `> [!NOTE]\n` +
      `> Generated autonomously by the ${BRAND.name} Remediation & DevSecOps Engine.`;

    await recordAuditEvent({
      workspaceId: rbac.auth.workspaceId,
      actor: rbac.auth.userEmail || rbac.auth.keyName || "DevSecOps Engine",
      action: "HOTFIX_PATCH_GENERATED",
      targetName: repo,
      severity: "INFO",
      details: { branchName, cweId, filePath, vulnTitle },
    });

    return NextResponse.json({
      success: true,
      branchName,
      commitMessage,
      filePath,
      patch,
      prTitle,
      prBody,
    });
  } catch {
    return NextResponse.json(
      { error: "Failed to generate hotfix patch" },
      { status: 500 }
    );
  }
}
