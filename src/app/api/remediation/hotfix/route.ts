import { NextResponse } from "next/server";
import { BRAND } from "@/config/brand";
import { enforceRbac } from "@/lib/auth/rbac";
import { recordAuditEvent } from "@/lib/audit/auditLogger";

export async function POST(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const body = await req.json();
    const {
      vulnTitle = "Security Vulnerability",
      cweId = "CWE-SECURITY",
      filePath = "src/index.ts",
      originalSnippet = "// Vulnerable code",
      remediationSnippet = "// Remediated secure code",
      repo = "owner/repository",
    } = body;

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
      actor: "DevSecOps Engine",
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
  } catch (error: unknown) {
    return NextResponse.json(
      { error: "Failed to generate hotfix patch", details: (error as Error).message },
      { status: 500 }
    );
  }
}
