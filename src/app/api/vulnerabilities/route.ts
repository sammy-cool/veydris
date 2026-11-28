import { NextResponse } from "next/server";
import { enforceRbac } from "@/lib/auth/rbac";
import { recordAuditEvent } from "@/lib/audit/auditLogger";
import { parseJsonBody } from "@/lib/api/apiResponse";
import { broadcastSystemEvent } from "@/lib/events/systemEventBus";
import { findTargetById } from "@/lib/repositories/targetRepository";
import {
  createVulnerabilityAndRescore,
  deleteVulnerabilityAndRescore,
  queryVulnerabilities,
  updateVulnerabilityStatusAndRescore,
} from "@/lib/repositories/vulnerabilityRepository";

const VALID_STATUSES = ["OPEN", "IN_REVIEW", "RESOLVED", "FALSE_POSITIVE"];
const VALID_SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];

function toCsvCell(val: string | number | null | undefined): string {
  if (val === null || val === undefined) return '""';
  const raw = String(val);
  const neutralized = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
  return `"${neutralized.replace(/"/g, '""')}"`;
}

export async function GET(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR", "AUDITOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const { searchParams } = new URL(req.url);
    const page = Math.max(1, parseInt(searchParams.get("page") || "1", 10) || 1);
    const limit = Math.min(250, Math.max(1, parseInt(searchParams.get("limit") || "100", 10) || 100));

    const { total, items } = await queryVulnerabilities(
      {
        severity: searchParams.get("severity"),
        status: searchParams.get("status"),
        targetId: searchParams.get("targetId"),
        query: searchParams.get("q"),
      },
      page,
      limit
    );

    if (searchParams.get("format") === "csv") {
      const csvHeader = ["ID", "Target", "Title", "Severity", "CVSS", "Status", "Affected URL", "CVE", "CWE", "Detected At"];
      const rows = items.map((v) =>
        [
          toCsvCell(v.id),
          toCsvCell(v.targetName),
          toCsvCell(v.title),
          toCsvCell(v.severity),
          toCsvCell(v.cvssScore),
          toCsvCell(v.status),
          toCsvCell(v.affectedUrl),
          toCsvCell(v.cveId || ""),
          toCsvCell(v.cweId || ""),
          toCsvCell(v.detectedAt),
        ].join(",")
      );
      const csvContent = [csvHeader.join(","), ...rows].join("\r\n");
      return new NextResponse(csvContent, {
        status: 200,
        headers: {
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
      });
    }

    return NextResponse.json(items, {
      headers: {
        "X-Total-Count": String(total),
        "X-Page": String(page),
        "X-Limit": String(limit),
      },
    });
  } catch (error: unknown) {
    return NextResponse.json(
      { error: "Failed to fetch vulnerabilities", details: (error as Error).message },
      { status: 500 }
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
    if (!VALID_STATUSES.includes(status)) {
      return NextResponse.json(
        { error: `Invalid status '${status}'. Must be one of: ${VALID_STATUSES.join(", ")}` },
        { status: 400 }
      );
    }

    const updated = await updateVulnerabilityStatusAndRescore(id, status);

    await recordAuditEvent({
      actor: rbac.auth.userEmail || "Security Auditor",
      action: "VULNERABILITY_STATUS_CHANGED",
      targetId: updated.targetId,
      severity: status === "RESOLVED" ? "INFO" : "WARNING",
      details: { vulnId: id, status, title: updated.title },
    });

    broadcastSystemEvent("VULN_STATUS_CHANGED", {
      vulnId: updated.id,
      status: updated.status,
      targetId: updated.targetId,
      title: updated.title,
    });

    return NextResponse.json(updated);
  } catch (error: unknown) {
    return NextResponse.json(
      { error: "Failed to update vulnerability status", details: (error as Error).message },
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

    const parsedBody = await parseJsonBody<Record<string, any>>(req);
    if (!parsedBody.ok) return parsedBody.response;
    const body = parsedBody.data;
    const {
      targetId,
      title,
      severity = "HIGH",
      cveId,
      cweId,
      cvssScore = 7.0,
      affectedUrl,
      httpMethod = "GET",
      parameter,
      description,
      proofOfConcept,
      remediation,
    } = body;

    if (typeof targetId !== "string" || !targetId.trim() || typeof title !== "string" || !title.trim() || typeof description !== "string" || !description.trim()) {
      return NextResponse.json(
        { error: "targetId, title, and description strings are required" },
        { status: 400 }
      );
    }

    const numericCvss = typeof cvssScore === "number" ? cvssScore : Number(cvssScore ?? 7.0);
    if (!Number.isFinite(numericCvss) || numericCvss < 0 || numericCvss > 10) {
      return NextResponse.json(
        { error: "cvssScore must be a number between 0.0 and 10.0" },
        { status: 400 }
      );
    }

    const normalizedSeverity = String(severity || "HIGH").toUpperCase();
    if (!VALID_SEVERITIES.includes(normalizedSeverity)) {
      return NextResponse.json(
        { error: `Invalid severity '${severity}'. Must be one of: ${VALID_SEVERITIES.join(", ")}` },
        { status: 400 }
      );
    }

    const target = await findTargetById(targetId);
    if (!target) {
      return NextResponse.json({ error: "Target not found" }, { status: 404 });
    }

    const created = await createVulnerabilityAndRescore({
      targetId,
      targetUrl: target.url,
      targetSslStatus: target.sslStatus,
      title: title.trim(),
      severity: normalizedSeverity,
      cveId,
      cweId,
      cvssScore: numericCvss,
      affectedUrl,
      httpMethod,
      parameter,
      description: description.trim(),
      proofOfConcept,
      remediation,
    });

    await recordAuditEvent({
      actor: rbac.auth.userEmail || rbac.auth.keyName || "Security Operator",
      action: "VULNERABILITY_CREATED",
      targetId,
      severity: normalizedSeverity === "CRITICAL" ? "CRITICAL" : "WARNING",
      details: { vulnId: created.id, title: created.title, cvssScore: numericCvss },
    });

    return NextResponse.json(created, { status: 201 });
  } catch (error: unknown) {
    return NextResponse.json(
      { error: "Failed to create vulnerability", details: (error as Error).message },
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
    const id = searchParams.get("id");
    if (!id) {
      return NextResponse.json({ error: "Vulnerability id is required" }, { status: 400 });
    }

    const deleted = await deleteVulnerabilityAndRescore(id);
    if (!deleted) {
      return NextResponse.json({ error: "Vulnerability not found" }, { status: 404 });
    }

    return NextResponse.json({ success: true, message: "Vulnerability deleted successfully" });
  } catch (error: unknown) {
    return NextResponse.json(
      { error: "Failed to delete vulnerability", details: (error as Error).message },
      { status: 500 }
    );
  }
}
