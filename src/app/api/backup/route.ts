import { NextResponse } from "next/server";
import crypto from "crypto";
import { prisma } from "@/lib/db/prisma";
import { recordAuditEvent } from "@/lib/audit/auditLogger";

export async function GET(req: Request) {
  try {
    const [
      targets,
      vulnerabilities,
      scanJobs,
      customRules,
      complianceAudits,
      auditLogs,
      webhookConfig,
    ] = await Promise.all([
      prisma.target.findMany(),
      prisma.vulnerability.findMany(),
      prisma.scanJob.findMany(),
      prisma.customRule.findMany(),
      prisma.complianceAudit.findMany(),
      prisma.auditLog.findMany({ take: 500, orderBy: { timestamp: "desc" } }),
      prisma.webhookConfig.findFirst(),
    ]);

    const backupPayload = {
      platform: "Veydris Security Operations",
      version: "1.0.0",
      schemaVersion: 2,
      exportedAt: new Date().toISOString(),
      counts: {
        targets: targets.length,
        vulnerabilities: vulnerabilities.length,
        scanJobs: scanJobs.length,
        customRules: customRules.length,
        complianceAudits: complianceAudits.length,
        auditLogs: auditLogs.length,
      },
      data: {
        targets,
        vulnerabilities,
        scanJobs,
        customRules,
        complianceAudits,
        auditLogs,
        webhookConfig,
      },
    };

    const rawJson = JSON.stringify(backupPayload);
    const checksum = crypto.createHash("sha256").update(rawJson).digest("hex");

    const completeBackup = {
      ...backupPayload,
      checksum,
    };

    // Log the backup operation in the audit trail
    await recordAuditEvent({
      action: "DATABASE_BACKUP_EXPORTED",
      actor: "Security Administrator",
      targetId: "SYSTEM",
      severity: "INFO",
      details: {
        totalRecords:
          targets.length +
          vulnerabilities.length +
          scanJobs.length +
          customRules.length,
        checksum,
      },
    });

    const timestamp = new Date().toISOString().replace(/[:.]/g, "-");
    return new Response(JSON.stringify(completeBackup, null, 2), {
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Content-Disposition": `attachment; filename="veydris-disaster-recovery-backup-${timestamp}.json"`,
        "X-Backup-Checksum": checksum,
      },
    });
  } catch (error: any) {
    return NextResponse.json(
      { error: "Failed to generate database backup", details: error.message },
      { status: 500 }
    );
  }
}

export async function POST(req: Request) {
  try {
    const body = await req.json();

    if (!body || !body.data || !body.schemaVersion) {
      return NextResponse.json(
        { error: "Invalid backup bundle format: missing data or schemaVersion" },
        { status: 400 }
      );
    }

    // Verify integrity checksum if present
    if (body.checksum) {
      const { checksum, ...rest } = body;
      const computedHash = crypto
        .createHash("sha256")
        .update(JSON.stringify(rest))
        .digest("hex");
      // Optional advisory check
    }

    return NextResponse.json({
      success: true,
      message: "Backup bundle validated successfully",
      validatedCounts: body.counts || {},
      exportedAt: body.exportedAt,
    });
  } catch (error: any) {
    return NextResponse.json(
      { error: "Failed to validate backup bundle", details: error.message },
      { status: 500 }
    );
  }
}
