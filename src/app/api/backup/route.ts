import { NextResponse } from "next/server";
import { BRAND } from "@/config/brand";
import { APP_META } from "@/constants";
import { exportSystemBackupSnapshot } from "@/lib/repositories/systemRepository";
import { recordAuditEvent } from "@/lib/audit/auditLogger";
import { enforceRbac } from "@/lib/auth/rbac";
import { BackupInputError, MAX_BACKUP_BYTES, backupChecksum, inspectBackupSnapshot, readBackupSnapshot } from "@/lib/backup/snapshotIntegrity";

export async function GET(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const {
      targets,
      vulnerabilities,
      scanJobs,
      customRules,
      complianceAudits,
      auditLogs,
    } = await exportSystemBackupSnapshot(rbac.auth.workspaceId);

    const backupPayload = {
      platform: `${BRAND.name} Security Operations`,
      version: APP_META.version,
      schemaVersion: 2,
      scope: "bounded-record-export",
      provenance: "unverified-stored-records",
      limits: { targets: 500, vulnerabilities: 2000, scanJobs: 1000, customRules: 500, complianceAudits: 500, auditLogs: 500 },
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
      },
    };

    const checksum = await backupChecksum(backupPayload);

    const completeBackup = {
      ...backupPayload,
      checksum,
    };

    const serialized = JSON.stringify(completeBackup);
    if (new TextEncoder().encode(serialized).byteLength > MAX_BACKUP_BYTES) {
      return NextResponse.json({ error: "Record export exceeds the 5 MiB inspection limit. Use a database-level backup." }, { status: 413 });
    }

    // Log the backup operation in the audit trail scoped to the caller's workspace
    await recordAuditEvent({
      workspaceId: rbac.auth.workspaceId,
      action: "DATABASE_BACKUP_EXPORTED",
      actor: rbac.auth.userEmail || rbac.auth.keyName || "Security Administrator",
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
    return new Response(serialized, {
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Content-Disposition": `attachment; filename="veydris-workspace-records-${timestamp}.json"`,
        "X-Backup-Checksum": checksum,
        "Cache-Control": "no-store, private",
      },
    });
  } catch {
    return NextResponse.json(
      { error: "Failed to export workspace records" },
      { status: 500 }
    );
  }
}

export async function POST(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN"]);
    if (!rbac.allowed) return rbac.errorResponse!;

    const snapshot = await readBackupSnapshot(req);
    const review = await inspectBackupSnapshot(snapshot);
    if (review.restoreRequested) {
      return NextResponse.json({ error: "Snapshot restore is paused. No records were changed." }, { status: 409 });
    }
    return NextResponse.json({
      success: true,
      restored: false,
      checksumMatched: true,
      authenticity: "unverified",
      message: "Checksum and record-section counts checked. No records were changed; source authenticity and recovery readiness are unverified.",
      validatedCounts: review.counts,
    }, { headers: { "Cache-Control": "no-store, private" } });
  } catch (error) {
    if (error instanceof BackupInputError) {
      return NextResponse.json({ error: error.message }, { status: error.status });
    }
    return NextResponse.json({ error: "Failed to inspect snapshot" }, { status: 500 });
  }
}
