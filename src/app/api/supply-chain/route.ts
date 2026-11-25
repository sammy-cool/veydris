import { NextResponse } from "next/server";
import { z } from "zod";
import { enforceRbac } from "@/lib/auth/rbac";
import { recordAuditEvent } from "@/lib/audit/auditLogger";
import {
  auditSupplyChain,
  auditWorkspaceDependencies,
} from "@/lib/scanner/sbomSupplyChainEngine";

const supplyChainPostSchema = z.object({
  projectName: z.string().min(1).max(120).optional(),
  liveOsvLookup: z.boolean().optional().default(false),
  manifestJson: z.record(z.unknown()),
  lockfileJson: z.record(z.unknown()).nullable().optional(),
});

export async function GET(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR", "AUDITOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const url = new URL(req.url);
    const format = url.searchParams.get("format");
    const liveOsv = url.searchParams.get("liveOsv") === "true";

    const result = await auditWorkspaceDependencies(process.cwd(), liveOsv);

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
    return NextResponse.json(
      { error: "Failed to audit workspace supply chain", details: (error as Error).message },
      { status: 500 }
    );
  }
}

export async function POST(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const rawBody = await req.json();
    const parsed = supplyChainPostSchema.safeParse(rawBody);
    if (!parsed.success) {
      return NextResponse.json(
        { error: "Invalid supply chain manifest payload", details: parsed.error.flatten() },
        { status: 400 }
      );
    }

    const result = await auditSupplyChain(parsed.data);

    await recordAuditEvent({
      actor: rbac.auth.userEmail || rbac.auth.keyName || "SecOps Operator",
      action: "SBOM_SUPPLY_CHAIN_AUDIT",
      targetName: result.projectName,
      severity: result.summary.owaspA06Status === "FAIL" ? "WARNING" : "INFO",
      details: result.summary,
    });

    return NextResponse.json({ success: true, ...result });
  } catch (error: unknown) {
    return NextResponse.json(
      { error: "Failed to execute supply chain audit", details: (error as Error).message },
      { status: 500 }
    );
  }
}
