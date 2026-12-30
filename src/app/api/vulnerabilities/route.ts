import { NextResponse } from "next/server";
import { z } from "zod";
import { enforceRbac } from "@/lib/auth/rbac";
import { recordAuditEvent } from "@/lib/audit/auditLogger";
import { parseJsonBody, clampPaginationLimit, escapeCsvCell } from "@/lib/api/apiResponse";
import { broadcastSystemEvent } from "@/lib/events/systemEventBus";
import { findTargetById } from "@/lib/repositories/targetRepository";
import {
  createVulnerabilityAndRescore,
  deleteVulnerabilityAndRescore,
  queryVulnerabilities,
  updateVulnerabilityStatusAndRescore,
} from "@/lib/repositories/vulnerabilityRepository";

import { FINDING_STATUSES, isFindingStatus, FindingDispositionConflict, VERIFICATION_STATUS } from "@/lib/remediation/findingDisposition";

const privateReadHeaders = { "Cache-Control": "private, no-store" };

const createVulnerabilityBodySchema = z.object({
  targetId: z.string().trim().min(1, "targetId, title, and description strings are required"),
  title: z.string().trim().min(1, "targetId, title, and description strings are required").max(300),
  severity: z
    .string()
    .optional()
    .default("HIGH")
    .transform((s) => s.trim().toUpperCase())
    .refine(
      (s): s is "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO" =>
        ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].includes(s),
      { message: "Invalid severity. Must be one of: CRITICAL, HIGH, MEDIUM, LOW, INFO" }
    ),
  cveId: z.string().trim().max(50).nullable().optional(),
  cweId: z.string().trim().max(50).nullable().optional(),
  cvssScore: z.coerce
    .number()
    .finite()
    .min(0, "cvssScore must be a number between 0.0 and 10.0")
    .max(10, "cvssScore must be a number between 0.0 and 10.0")
    .optional()
    .default(7.0),
  affectedUrl: z.string().trim().max(1000).optional(),
  httpMethod: z.string().trim().max(20).optional().default("GET"),
  parameter: z.string().trim().max(200).nullable().optional(),
  description: z.string().trim().min(1, "targetId, title, and description strings are required").max(5000),
  proofOfConcept: z.string().max(10_000).nullable().optional(),
  remediation: z.string().max(10_000).nullable().optional(),
});

export async function GET(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR", "AUDITOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const { searchParams } = new URL(req.url);
    const page = Math.max(1, parseInt(searchParams.get("page") || "1", 10) || 1);
    const limit = clampPaginationLimit(searchParams.get("limit"), 100, 250);

    const { total, items } = await queryVulnerabilities(
      {
        workspaceId: rbac.auth.workspaceId,
        severity: searchParams.get("severity"),
        status: searchParams.get("status"),
        targetId: searchParams.get("targetId"),
        query: searchParams.get("q"),
      },
      page,
      limit
    );

    if (searchParams.get("format") === "csv") {
      const csvHeader = ["ID", "Target", "Title", "Severity", "CVSS", "Status", "Affected URL", "CVE", "CWE", "Detected At", "Verification Status"];
      const rows = items.map((v) =>
        [
          escapeCsvCell(v.id),
          escapeCsvCell(v.targetName),
          escapeCsvCell(v.title),
          escapeCsvCell(v.severity),
          escapeCsvCell(v.cvssScore),
          escapeCsvCell(v.status),
          escapeCsvCell(v.affectedUrl),
          escapeCsvCell(v.cveId || ""),
          escapeCsvCell(v.cweId || ""),
          escapeCsvCell(v.detectedAt),
          escapeCsvCell(v.verificationStatus),
        ].join(",")
      );
      const csvContent = [csvHeader.join(","), ...rows].join("\r\n");
      return new NextResponse(csvContent, {
        status: 200,
        headers: {
          ...privateReadHeaders,
          "Content-Type": "text/csv; charset=utf-8",
          "Content-Disposition": `attachment; filename="veydris-vulnerabilities-${Date.now()}.csv"`,
        },
      });
    }

    if (searchParams.get("format") === "paginated") {
      return NextResponse.json({
        items,
        total,
        page,
        limit,
        totalPages: Math.ceil(total / limit),
      }, { headers: privateReadHeaders });
    }

    return NextResponse.json(items, {
      headers: {
        ...privateReadHeaders,
        "X-Total-Count": String(total),
        "X-Page": String(page),
        "X-Limit": String(limit),
      },
    });
  } catch {
    return NextResponse.json(
      { error: "Failed to fetch vulnerabilities" },
      { status: 500, headers: privateReadHeaders }
    );
  }
}

export async function PATCH(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const parsedBody = await parseJsonBody<Record<string, unknown>>(req);
    if (!parsedBody.ok) return parsedBody.response;
    const { id, status } = parsedBody.data;
    if (typeof id !== "string" || !id || typeof status !== "string" || !status) {
      return NextResponse.json({ error: "id and status are required" }, { status: 400 });
    }
    if (!isFindingStatus(status)) {
      return NextResponse.json(
        { error: `Invalid status '${status}'. Must be one of: ${FINDING_STATUSES.join(", ")}` },
        { status: 400 }
      );
    }

    const { record: updated, changed } = await updateVulnerabilityStatusAndRescore(
      id, status, rbac.auth.workspaceId, rbac.auth.userEmail || rbac.auth.keyName || "Operator"
    );

    if (changed) {
      broadcastSystemEvent(
        "VULN_STATUS_CHANGED",
        { vulnId: updated.id, status: updated.status, targetId: updated.targetId, title: updated.title },
        rbac.auth.workspaceId
      );
    }
    return NextResponse.json({ ...updated, verificationStatus: VERIFICATION_STATUS });
  } catch (error: unknown) {
    if (error instanceof FindingDispositionConflict) {
      return NextResponse.json({ error: error.message }, { status: 409 });
    }
    const code = (error as { code?: string })?.code;
    const msg = error instanceof Error ? error.message.toLowerCase() : "";
    if (code === "P2025" || msg.includes("not found")) {
      return NextResponse.json({ error: "Vulnerability not found" }, { status: 404 });
    }
    return NextResponse.json(
      { error: "Failed to update vulnerability status" },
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

    const parsedBody = await parseJsonBody<Record<string, unknown>>(req);
    if (!parsedBody.ok) return parsedBody.response;

    const validated = createVulnerabilityBodySchema.safeParse(parsedBody.data);
    if (!validated.success) {
      return NextResponse.json(
        { error: validated.error.issues[0]?.message || "Invalid vulnerability payload" },
        { status: 400 }
      );
    }

    const {
      targetId,
      title,
      severity,
      cveId,
      cweId,
      cvssScore,
      affectedUrl,
      httpMethod,
      parameter,
      description,
      proofOfConcept,
      remediation,
    } = validated.data;

    const target = await findTargetById(targetId, rbac.auth.workspaceId);
    if (!target) {
      return NextResponse.json({ error: "Target not found" }, { status: 404 });
    }

    const created = await createVulnerabilityAndRescore({
      targetId,
      targetUrl: target.url,
      targetSslStatus: target.sslStatus,
      title,
      severity,
      cveId,
      cweId,
      cvssScore,
      affectedUrl,
      httpMethod,
      parameter,
      description,
      proofOfConcept,
      remediation,
    });

    await recordAuditEvent({
      workspaceId: rbac.auth.workspaceId,
      actor: rbac.auth.userEmail || rbac.auth.keyName || "Security Operator",
      action: "VULNERABILITY_CREATED",
      targetId,
      severity: severity === "CRITICAL" ? "CRITICAL" : "WARNING",
      details: { vulnId: created.id, title: created.title, cvssScore },
    });

    return NextResponse.json({ ...created, verificationStatus: VERIFICATION_STATUS }, { status: 201 });
  } catch {
    return NextResponse.json(
      { error: "Failed to create vulnerability" },
      { status: 500 }
    );
  }
}

export async function DELETE(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const { searchParams } = new URL(req.url);
    const id = searchParams.get("id")?.trim();
    if (!id) {
      return NextResponse.json({ error: "Vulnerability id is required" }, { status: 400 });
    }

    const deleted = await deleteVulnerabilityAndRescore(id, rbac.auth.workspaceId);
    if (!deleted) {
      return NextResponse.json({ error: "Vulnerability not found" }, { status: 404 });
    }

    return NextResponse.json({ success: true, message: "Vulnerability deleted successfully" });
  } catch {
    return NextResponse.json(
      { error: "Failed to delete vulnerability" },
      { status: 500 }
    );
  }
}
