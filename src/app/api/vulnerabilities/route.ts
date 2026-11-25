import { NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { calculateSecurityScore } from "@/lib/domain/calculator";
import { enforceRbac } from "@/lib/auth/rbac";
import { recordAuditEvent } from "@/lib/audit/auditLogger";
import { broadcastSystemEvent } from "@/lib/events/systemEventBus";
import { Severity, VulnerabilityStatus } from "@/types";

export async function GET(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR", "AUDITOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const { searchParams } = new URL(req.url);
    const severity = searchParams.get("severity");
    const status = searchParams.get("status");
    const targetId = searchParams.get("targetId");
    const query = searchParams.get("q");

    const whereClause: Record<string, unknown> = {};

    if (severity && severity !== "ALL") {
      whereClause.severity = severity;
    }
    if (status && status !== "ALL") {
      whereClause.status = status;
    }
    if (targetId && targetId !== "ALL") {
      whereClause.targetId = targetId;
    }
    if (query && query.trim()) {
      const q = query.trim();
      whereClause.OR = [
        { title: { contains: q } },
        { cveId: { contains: q } },
        { affectedUrl: { contains: q } },
      ];
    }

    const page = Math.max(1, parseInt(searchParams.get("page") || "1", 10) || 1);
    const limit = Math.min(250, Math.max(1, parseInt(searchParams.get("limit") || "100", 10) || 100));
    const skip = (page - 1) * limit;

    const [total, vulnerabilities] = await Promise.all([
      prisma.vulnerability.count({ where: whereClause }),
      prisma.vulnerability.findMany({
        where: whereClause,
        skip,
        take: limit,
        orderBy: [{ cvssScore: "desc" }, { detectedAt: "desc" }],
        include: {
          target: {
            select: { name: true, url: true },
          },
        },
      }),
    ]);

    const mapped = vulnerabilities.map((v) => ({
      id: v.id,
      targetId: v.targetId,
      targetName: v.target?.name,
      targetUrl: v.target?.url,
      scanJobId: v.scanJobId,
      title: v.title,
      severity: v.severity,
      cveId: v.cveId,
      cweId: v.cweId,
      cvssScore: v.cvssScore,
      status: v.status,
      affectedUrl: v.affectedUrl,
      httpMethod: v.httpMethod,
      parameter: v.parameter,
      description: v.description,
      proofOfConcept: v.proofOfConcept,
      remediation: v.remediation,
      detectedAt: v.detectedAt.toISOString(),
      resolvedAt: v.resolvedAt?.toISOString() || null,
    }));

    if (searchParams.get("format") === "csv") {
      const csvHeader = ["ID", "Target", "Title", "Severity", "CVSS", "Status", "Affected URL", "CVE", "CWE", "Detected At"];
      const escapeCsv = (str: string | number | null | undefined) => {
        if (str === null || str === undefined) return '""';
        const s = String(str).replace(/"/g, '""');
        return `"${s}"`;
      };

      const rows = mapped.map((v) => [
        escapeCsv(v.id),
        escapeCsv(v.targetName),
        escapeCsv(v.title),
        escapeCsv(v.severity),
        escapeCsv(v.cvssScore),
        escapeCsv(v.status),
        escapeCsv(v.affectedUrl),
        escapeCsv(v.cveId || ""),
        escapeCsv(v.cweId || ""),
        escapeCsv(v.detectedAt),
      ].join(","));

      const csvContent = [csvHeader.join(","), ...rows].join("\r\n");

      return new Response(csvContent, {
        headers: {
          "Content-Type": "text/csv; charset=utf-8",
          "Content-Disposition": `attachment; filename="veydris-vulnerabilities-${Date.now()}.csv"`,
        },
      });
    }

    if (searchParams.get("format") === "paginated") {
      return NextResponse.json({
        items: mapped,
        total,
        page,
        limit,
        totalPages: Math.ceil(total / limit),
      });
    }

    return NextResponse.json(mapped, {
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

    const body = await req.json();
    const { id, status } = body;

    if (!id || !status) {
      return NextResponse.json({ error: "id and status are required" }, { status: 400 });
    }

    const VALID_STATUSES = ["OPEN", "IN_REVIEW", "RESOLVED", "FALSE_POSITIVE"];
    if (!VALID_STATUSES.includes(status)) {
      return NextResponse.json(
        { error: `Invalid status '${status}'. Must be one of: ${VALID_STATUSES.join(", ")}` },
        { status: 400 }
      );
    }

    const updated = await prisma.vulnerability.update({
      where: { id },
      data: {
        status,
        resolvedAt: status === "RESOLVED" ? new Date() : null,
      },
    });

    // Recalculate target security score with TLS posture
    const [targetVulns, target] = await Promise.all([
      prisma.vulnerability.findMany({ where: { targetId: updated.targetId } }),
      prisma.target.findUnique({ where: { id: updated.targetId }, select: { sslStatus: true } }),
    ]);

    const newScore = calculateSecurityScore(
      targetVulns.map((v) => ({
        severity: v.severity as Severity,
        status: v.status as VulnerabilityStatus,
      })),
      target?.sslStatus
    );

    await prisma.target.update({
      where: { id: updated.targetId },
      data: { securityScore: newScore },
    });

    await recordAuditEvent({
      actor: "Security Auditor",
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

    const body = await req.json();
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

    if (!targetId || !title || !description) {
      return NextResponse.json(
        { error: "targetId, title, and description are required" },
        { status: 400 }
      );
    }

    const VALID_SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
    const normalizedSeverity = (severity || "HIGH").toUpperCase();
    if (!VALID_SEVERITIES.includes(normalizedSeverity)) {
      return NextResponse.json(
        { error: `Invalid severity '${severity}'. Must be one of: ${VALID_SEVERITIES.join(", ")}` },
        { status: 400 }
      );
    }

    const target = await prisma.target.findUnique({ where: { id: targetId } });
    if (!target) {
      return NextResponse.json({ error: "Target not found" }, { status: 404 });
    }

    const created = await prisma.vulnerability.create({
      data: {
        targetId,
        title,
        severity: severity.toUpperCase(),
        cveId: cveId || null,
        cweId: cweId || null,
        cvssScore: Number(cvssScore) || 7.0,
        status: "OPEN",
        affectedUrl: affectedUrl || target.url,
        httpMethod: httpMethod || "GET",
        parameter: parameter || null,
        description,
        proofOfConcept: proofOfConcept || null,
        remediation: remediation || null,
      },
    });

    // Recalculate target security score
    const targetVulns = await prisma.vulnerability.findMany({
      where: { targetId },
    });

    const newScore = calculateSecurityScore(
      targetVulns.map((v) => ({
        severity: v.severity as Severity,
        status: v.status as VulnerabilityStatus,
      })),
      target.sslStatus
    );

    await prisma.target.update({
      where: { id: targetId },
      data: { securityScore: newScore },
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

    const existing = await prisma.vulnerability.findUnique({
      where: { id },
      include: { target: { select: { sslStatus: true } } },
    });
    if (!existing) {
      return NextResponse.json({ error: "Vulnerability not found" }, { status: 404 });
    }

    await prisma.vulnerability.delete({ where: { id } });

    // Recalculate target security score
    const targetVulns = await prisma.vulnerability.findMany({
      where: { targetId: existing.targetId },
    });

    const newScore = calculateSecurityScore(
      targetVulns.map((v) => ({
        severity: v.severity as Severity,
        status: v.status as VulnerabilityStatus,
      })),
      existing.target?.sslStatus
    );

    await prisma.target.update({
      where: { id: existing.targetId },
      data: { securityScore: newScore },
    });

    return NextResponse.json({ success: true, message: "Vulnerability deleted successfully" });
  } catch (error: unknown) {
    return NextResponse.json(
      { error: "Failed to delete vulnerability", details: (error as Error).message },
      { status: 500 }
    );
  }
}
