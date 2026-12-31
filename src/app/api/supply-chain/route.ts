import { isPracticeManifest } from "@/lib/practiceManifest";
import { MANIFEST_JSON_BYTES } from "@/lib/api/boundedJson";
import { NextResponse } from "next/server";
import { z } from "zod";
import { targetExistsById } from "@/lib/repositories/targetRepository";
import { enforceRbac } from "@/lib/auth/rbac";
import { logger } from "@/lib/logger";
import { apiError, parseJsonBody } from "@/lib/api/apiResponse";
import { recordAuditEvent } from "@/lib/audit/auditLogger";
import {
  auditSupplyChain,
  auditWorkspaceDependencies,
} from "@/lib/scanner/sbomSupplyChainEngine";
import { promoteSupplyChainVulnerabilities } from "@/lib/repositories/vulnerabilityRepository";

const supplyChainPostSchema = z.object({
  ecosystem: z.enum(["npm", "pypi", "go"]).optional().default("npm"),
  projectName: z.string().min(1).max(120).optional(),
  liveOsvLookup: z.boolean().optional().default(false),
  targetId: z.string().min(1).optional(),
  promoteToBacklog: z.boolean().optional().default(false),
  manifestJson: z.record(z.string(), z.unknown()).optional(),
  rawManifestText: z.string().max(200_000).optional(),
  lockfileJson: z.record(z.string(), z.unknown()).nullable().optional(),
});

export async function GET(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR", "AUDITOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const url = new URL(req.url);
    const format = url.searchParams.get("format");
    if (url.searchParams.get("liveOsv") === "true") {
      return apiError("Live OSV lookup requires explicit custom manifest submission; server dependency inventory is not sent.", 400);
    }

    const result = await auditWorkspaceDependencies(process.cwd(), false);

    if (format === "cyclonedx") {
      return new NextResponse(JSON.stringify(result.cyclonedxSbom, null, 2), {
        status: 200,
        headers: {
          "Content-Type": "application/vnd.cyclonedx+json; charset=utf-8",
          "Content-Disposition": `attachment; filename="${result.projectName}-sbom.cdx.json"`,
          "X-Content-Type-Options": "nosniff",
        },
      });
    }

    return NextResponse.json({ success: true, ...result });
  } catch (error: unknown) {
    logger.error("Failed to audit workspace supply chain", { error });
    return apiError("Failed to audit workspace supply chain", 500);
  }
}

export async function POST(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const parsedBody = await parseJsonBody(req, undefined, MANIFEST_JSON_BYTES);
    if (!parsedBody.ok) return parsedBody.response;
    const parsed = supplyChainPostSchema.safeParse(parsedBody.data);
    if (!parsed.success) {
      return NextResponse.json(
        { error: "Invalid supply chain manifest payload", details: parsed.error.flatten() },
        { status: 400 }
      );
    }

    const { ecosystem, manifestJson, rawManifestText } = parsed.data;
    if (ecosystem === "npm" ? !manifestJson : !rawManifestText?.trim()) {
      return apiError("Supply a manifest for the selected ecosystem.", 400);
    }

    if (parsed.data.targetId) {
      const targetExists = await targetExistsById(parsed.data.targetId, rbac.auth.workspaceId);
      if (!targetExists) {
        return NextResponse.json({ error: "Target not found" }, { status: 404 });
      }
    }

    if (isPracticeManifest(parsed.data)) {
      if (parsed.data.promoteToBacklog) return apiError("Practice results cannot be recorded", 400);
      const preview = await auditSupplyChain({ ...parsed.data, liveOsvLookup: false });
      return NextResponse.json({ success: true, ...preview, previewOnly: true }, {
        headers: { "Cache-Control": "private, no-store" },
      });
    }
    const result = await auditSupplyChain(parsed.data);

    let promotion: { promotedCount: number; skippedCount: number } | undefined;
    if (parsed.data.promoteToBacklog && parsed.data.targetId && result.vulnerabilities.length > 0) {
      promotion = await promoteSupplyChainVulnerabilities(
        parsed.data.targetId,
        result.vulnerabilities,
        rbac.auth.workspaceId
      );
    }

    await recordAuditEvent({
      workspaceId: rbac.auth.workspaceId,
      actor: rbac.auth.userEmail || rbac.auth.keyName || "SecOps Operator",
      action: "SBOM_SUPPLY_CHAIN_AUDIT",
      targetId: parsed.data.targetId,
      targetName: result.projectName,
      severity: result.summary.owaspA06Status === "FAIL" ? "WARNING" : "INFO",
      details: { ...result.summary, promotion },
    });

    return NextResponse.json({ success: true, ...result, promotion });
  } catch (error: unknown) {
    logger.error("Failed to execute supply chain audit", { error });
    return NextResponse.json(
      { error: "Failed to execute supply chain audit" },
      { status: 500 }
    );
  }
}
