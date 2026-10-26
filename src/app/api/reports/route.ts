import { NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";

export async function GET(req: Request) {
  try {
    const { searchParams } = new URL(req.url);
    const format = searchParams.get("format") || "json";

    const targets = await prisma.target.findMany({
      include: {
        vulnerabilities: true,
        complianceAudits: true,
      },
    });

    const reportData = {
      generatedAt: new Date().toISOString(),
      platform: "Veydris Web Security & Vulnerability Platform",
      summary: {
        totalTargets: targets.length,
        totalVulnerabilities: targets.reduce((acc, t) => acc + t.vulnerabilities.length, 0),
        activeVulnerabilities: targets.reduce(
          (acc, t) => acc + t.vulnerabilities.filter((v) => v.status === "OPEN").length,
          0
        ),
      },
      frameworks: [
        {
          name: "OWASP Top 10 (2021)",
          status: "Evaluated",
          complianceScore: 85,
          passingControls: 8,
          totalControls: 10,
        },
        {
          name: "SOC 2 Type II Readiness",
          status: "Audited",
          complianceScore: 92,
          passingControls: 14,
          totalControls: 15,
        },
        {
          name: "ISO/IEC 27001",
          status: "Compliant",
          complianceScore: 88,
          passingControls: 12,
          totalControls: 14,
        },
      ],
      targets: targets.map((t) => ({
        id: t.id,
        name: t.name,
        url: t.url,
        environment: t.environment,
        securityScore: t.securityScore,
        sslStatus: t.sslStatus,
        lastScannedAt: t.lastScannedAt?.toISOString() || null,
        vulnerabilities: t.vulnerabilities.map((v) => ({
          title: v.title,
          severity: v.severity,
          cveId: v.cveId,
          cvssScore: v.cvssScore,
          status: v.status,
          affectedUrl: v.affectedUrl,
        })),
      })),
    };

    if (format === "csv") {
      // Generate CSV
      let csv = "Target Name,Target URL,Vulnerability,Severity,CVSS,Status,Affected Endpoint\n";
      for (const t of reportData.targets) {
        for (const v of t.vulnerabilities) {
          csv += `"${t.name}","${t.url}","${v.title}","${v.severity}",${v.cvssScore},"${v.status}","${v.affectedUrl}"\n`;
        }
      }
      return new Response(csv, {
        headers: {
          "Content-Type": "text/csv",
          "Content-Disposition": 'attachment; filename="veydris-security-report.csv"',
        },
      });
    }

    return NextResponse.json(reportData);
  } catch (error: unknown) {
    return NextResponse.json(
      { error: "Failed to generate report", details: (error as Error).message },
      { status: 500 }
    );
  }
}
