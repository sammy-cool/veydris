import { NextResponse } from "next/server";
import { BRAND } from "@/config/brand";
import { enforceRbac } from "@/lib/auth/rbac";
import { recordAuditEvent } from "@/lib/audit/auditLogger";
import { parseJsonBody } from "@/lib/api/apiResponse";

export async function POST(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const parsedBody = await parseJsonBody<Record<string, unknown>>(req);
    if (!parsedBody.ok) return parsedBody.response;
    const raw = parsedBody.data;
    const vulnTitle = typeof raw.vulnTitle === "string" && raw.vulnTitle.trim() ? raw.vulnTitle : "Security Vulnerability";
    const cweId = typeof raw.cweId === "string" && raw.cweId.trim() ? raw.cweId : "CWE-SECURITY";
    const filePath = typeof raw.filePath === "string" && raw.filePath.trim() ? raw.filePath : "src/index.ts";
    const originalSnippet = typeof raw.originalSnippet === "string" ? raw.originalSnippet : "// Vulnerable code";
    const remediationSnippet = typeof raw.remediationSnippet === "string" ? raw.remediationSnippet : "// Remediated secure code";
    const repo = typeof raw.repo === "string" && raw.repo.trim() ? raw.repo : "owner/repository";

    const timestamp = Date.now();
    const branchName = `veydris/hotfix-${cweId.toLowerCase().replace(/[^a-z0-9]/g, "-")}-${timestamp.toString().slice(-6)}`;
    const commitMessage = `fix(security): remediate ${cweId} - ${vulnTitle}`;

    // Format standard unified diff patch
    const origLines = originalSnippet.split("\n");
    const remLines = remediationSnippet.split("\n");

    let patch = `--- a/${filePath}\n`;
    patch += `+++ b/${filePath}\n`;
    patch += `@@ -1,${origLines.length} +1,${remLines.length} @@\n`;
    for (const line of origLines) {
      patch += `-${line}\n`;
    }
    for (const line of remLines) {
      patch += `+${line}\n`;
    }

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
