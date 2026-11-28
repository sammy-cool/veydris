import { NextResponse } from "next/server";
import { z } from "zod";
import { enforceRbac } from "@/lib/auth/rbac";
import { prisma } from "@/lib/db/prisma";
import { parseJsonBody } from "@/lib/api/apiResponse";
import { recordAuditEvent } from "@/lib/audit/auditLogger";
import {
  generateBatchWafRules,
  generateWafVirtualPatch,
  WafFormat,
  WafVulnerabilityInput,
} from "@/lib/remediation/wafRuleGenerator";

const wafRequestSchema = z.object({
  vulnerabilityId: z.string().min(1).optional(),
  targetId: z.string().min(1).optional(),
  format: z.enum(["modsecurity", "nginx", "cloudflare", "all"]).default("all"),
  download: z.boolean().optional().default(false),
  vulnerability: z
    .object({
      id: z.string().optional(),
      title: z.string().min(1).max(200),
      category: z.string().max(100).optional(),
      severity: z.string().max(30).optional(),
      cweId: z.string().max(40).nullable().optional(),
      affectedUrl: z.string().max(500).optional(),
      description: z.string().max(2000).optional(),
    })
    .optional(),
});

function getDownloadMetadata(format: WafFormat): { filename: string; contentType: string } {
  if (format === "modsecurity") {
    return { filename: "veydris-modsecurity-rules.conf", contentType: "text/plain; charset=utf-8" };
  }
  if (format === "cloudflare") {
    return { filename: "veydris-cloudflare-waf-rules.txt", contentType: "text/plain; charset=utf-8" };
  }
  return { filename: "veydris-nginx-virtual-patch.conf", contentType: "text/plain; charset=utf-8" };
}

export async function POST(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR", "AUDITOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const parsedBody = await parseJsonBody(req);
    if (!parsedBody.ok) return parsedBody.response;
    const parsed = wafRequestSchema.safeParse(parsedBody.data);
    if (!parsed.success) {
      return NextResponse.json(
        { error: "Invalid WAF virtual patch request", details: parsed.error.flatten() },
        { status: 400 }
      );
    }

    const { vulnerabilityId, targetId, format, download, vulnerability } = parsed.data;
    let items: WafVulnerabilityInput[];
    let auditTargetName: string;

    if (vulnerabilityId) {
      const dbVuln = await prisma.vulnerability.findUnique({ where: { id: vulnerabilityId } });
      if (!dbVuln) {
        return NextResponse.json({ error: "Vulnerability not found" }, { status: 404 });
      }
      items = [dbVuln];
      auditTargetName = dbVuln.title;
    } else if (targetId) {
      const target = await prisma.target.findUnique({ where: { id: targetId } });
      if (!target) {
        return NextResponse.json({ error: "Target not found" }, { status: 404 });
      }
      const dbVulns = await prisma.vulnerability.findMany({
        where: { targetId, status: { in: ["OPEN", "IN_REVIEW"] } },
        orderBy: { cvssScore: "desc" },
        take: 50,
      });
      items = dbVulns;
      auditTargetName = target.name;
    } else if (vulnerability) {
      items = [vulnerability];
      auditTargetName = vulnerability.title;
    } else {
      return NextResponse.json(
        { error: "Provide vulnerabilityId, targetId, or inline vulnerability object" },
        { status: 400 }
      );
    }

    await recordAuditEvent({
      actor: rbac.auth.userEmail || rbac.auth.keyName || "SecOps Operator",
      action: "WAF_VIRTUAL_PATCH_GENERATED",
      targetId: vulnerabilityId || targetId,
      targetName: auditTargetName,
      severity: "INFO",
      details: { format, findingsCount: items.length },
    });

    if (download) {
      const exportFormat: Exclude<WafFormat, "all"> = format === "all" ? "nginx" : format;
      const content = generateBatchWafRules(items, exportFormat);
      const meta = getDownloadMetadata(exportFormat);
      return new NextResponse(content, {
        status: 200,
        headers: {
          "Content-Type": meta.contentType,
          "Content-Disposition": `attachment; filename="${meta.filename}"`,
          "X-Content-Type-Options": "nosniff",
        },
      });
    }

    const bundles = items.map(generateWafVirtualPatch);
    return NextResponse.json({
      success: true,
      format,
      count: bundles.length,
      bundle: bundles[0] || null,
      bundles,
    });
  } catch (error: unknown) {
    return NextResponse.json(
      { error: "Failed to generate WAF virtual patch", details: (error as Error).message },
      { status: 500 }
    );
  }
}
