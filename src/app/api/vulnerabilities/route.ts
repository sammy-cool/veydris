import { NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { calculateSecurityScore } from "@/lib/domain/calculator";
import { Severity, VulnerabilityStatus } from "@/types";

export async function GET(req: Request) {
  try {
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

    const vulnerabilities = await prisma.vulnerability.findMany({
      where: whereClause,
      orderBy: [{ cvssScore: "desc" }, { detectedAt: "desc" }],
      include: {
        target: {
          select: { name: true, url: true },
        },
      },
    });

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

    return NextResponse.json(mapped);
  } catch (error: unknown) {
    return NextResponse.json(
      { error: "Failed to fetch vulnerabilities", details: (error as Error).message },
      { status: 500 }
    );
  }
}

export async function PATCH(req: Request) {
  try {
    const body = await req.json();
    const { id, status } = body;

    if (!id || !status) {
      return NextResponse.json({ error: "id and status are required" }, { status: 400 });
    }

    const updated = await prisma.vulnerability.update({
      where: { id },
      data: {
        status,
        resolvedAt: status === "RESOLVED" ? new Date() : null,
      },
    });

    // Recalculate target security score
    const targetVulns = await prisma.vulnerability.findMany({
      where: { targetId: updated.targetId },
    });

    const newScore = calculateSecurityScore(
      targetVulns.map((v) => ({
        severity: v.severity as Severity,
        status: v.status as VulnerabilityStatus,
      }))
    );

    await prisma.target.update({
      where: { id: updated.targetId },
      data: { securityScore: newScore },
    });

    return NextResponse.json(updated);
  } catch (error: unknown) {
    return NextResponse.json(
      { error: "Failed to update vulnerability status", details: (error as Error).message },
      { status: 500 }
    );
  }
}
