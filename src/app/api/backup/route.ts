import { NextResponse } from "next/server";
import crypto from "crypto";
import { z } from "zod";
import { BRAND } from "@/config/brand";
import { APP_META } from "@/constants";
import {
  exportSystemBackupSnapshot,
  restoreSystemBackupAtomic,
} from "@/lib/repositories/systemRepository";
import { recordAuditEvent } from "@/lib/audit/auditLogger";
import { enforceRbac } from "@/lib/auth/rbac";
import { parseJsonBody } from "@/lib/api/apiResponse";
import { validateSsrfTarget } from "@/lib/security/ssrfValidator";

const backupTargetSchema = z
  .object({
    name: z.string().trim().min(1).max(120),
    url: z
      .string()
      .trim()
      .min(1)
      .max(500)
      .refine((v) => {
        try {
          const parsed = new URL(v);
          return parsed.protocol === "http:" || parsed.protocol === "https:";
        } catch {
          return false;
        }
      }, "Target URL must use http:// or https://"),
    environment: z.string().trim().max(40).optional(),
    securityScore: z.number().int().min(0).max(100).optional(),
    sslStatus: z.string().trim().max(40).optional(),
  })
  .passthrough();

const backupRuleSchema = z
  .object({
    id: z.string().trim().min(1).max(120),
    name: z.string().trim().min(1).max(120),
    description: z.string().max(1000).optional(),
    severity: z.enum(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]).optional(),
    matchType: z
      .enum(["header_missing", "header_contains", "header_not_contains", "body_contains", "status_code_equals"])
      .optional(),
    targetHeader: z.string().max(200).nullable().optional(),
    pattern: z.string().min(1).max(1000),
    remediation: z.string().max(2000).optional(),
    enabled: z.boolean().optional(),
  })
  .passthrough();

const backupBundleSchema = z
  .object({
    action: z.string().optional(),
    checksum: z.string().optional(),
    exportedAt: z.string().optional(),
    counts: z.record(z.string(), z.unknown()).optional(),
    schemaVersion: z.number().int().positive(),
    data: z
      .object({
        targets: z.array(backupTargetSchema).max(500).optional(),
        customRules: z.array(backupRuleSchema).max(500).optional(),
      })
      .passthrough(),
  })
  .passthrough();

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
      webhookConfig,
    } = await exportSystemBackupSnapshot(rbac.auth.workspaceId);

    const backupPayload = {
      platform: `${BRAND.name} Security Operations`,
      version: APP_META.version,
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
    return new Response(JSON.stringify(completeBackup, null, 2), {
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Content-Disposition": `attachment; filename="veydris-disaster-recovery-backup-${timestamp}.json"`,
        "X-Backup-Checksum": checksum,
        "Cache-Control": "no-store, private",
      },
    });
  } catch {
    return NextResponse.json(
      { error: "Failed to generate database backup" },
      { status: 500 }
    );
  }
}

async function validateBackupTargetsSsrf(
  targets: Array<{ url: string }> | undefined
): Promise<NextResponse | null> {
  if (!Array.isArray(targets)) return null;
  for (const t of targets) {
    const ssrf = await validateSsrfTarget(t.url);
    const isDnsUnresolvable = !ssrf.valid && Boolean(ssrf.error?.startsWith("DNS resolution failed"));
    if (!ssrf.valid && !isDnsUnresolvable) {
      return NextResponse.json(
        { error: `SSRF Security Violation in backup target '${t.url}': ${ssrf.error}` },
        { status: 403 }
      );
    }
  }
  return null;
}

function verifyBackupChecksum(rawBody: Record<string, unknown>): NextResponse | null {
  if (!rawBody.checksum) return null;
  const rest = Object.fromEntries(
    Object.entries(rawBody).filter(([k]) => k !== "checksum" && k !== "action")
  );
  const computedHash = crypto.createHash("sha256").update(JSON.stringify(rest)).digest("hex");
  if (rawBody.checksum !== computedHash) {
    return NextResponse.json(
      { error: "Backup integrity violation: SHA-256 checksum mismatch. Backup file may be corrupted or tampered." },
      { status: 400 }
    );
  }
  return null;
}

export async function POST(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const parsedBody = await parseJsonBody<Record<string, unknown>>(req);
    if (!parsedBody.ok) return parsedBody.response;
    const rawBody = parsedBody.data;

    if (!rawBody || !rawBody.data || !rawBody.schemaVersion) {
      return NextResponse.json(
        { error: "Invalid backup bundle format: missing data or schemaVersion" },
        { status: 400 }
      );
    }

    const checksumErr = verifyBackupChecksum(rawBody);
    if (checksumErr) return checksumErr;

    const validatedBundle = backupBundleSchema.safeParse(rawBody);
    if (!validatedBundle.success) {
      return NextResponse.json(
        { error: "Invalid backup bundle schema", details: validatedBundle.error.flatten().fieldErrors },
        { status: 400 }
      );
    }
    const body = validatedBundle.data;

    if (body.action !== "restore") {
      return NextResponse.json({
        success: true,
        restored: false,
        message: "Backup bundle validated successfully",
        validatedCounts: body.counts || {},
        exportedAt: body.exportedAt,
      });
    }

    if (!body.checksum || typeof body.checksum !== "string") {
      return NextResponse.json(
        { error: "Backup integrity violation: SHA-256 checksum is required for restore." },
        { status: 400 }
      );
    }

    const ssrfErr = await validateBackupTargetsSsrf(body.data.targets);
    if (ssrfErr) return ssrfErr;

    const { restoredTargets, restoredRules } = await restoreSystemBackupAtomic(
      body.data.targets,
      body.data.customRules,
      rbac.auth.workspaceId
    );

    await recordAuditEvent({
      workspaceId: rbac.auth.workspaceId,
      action: "DATABASE_RESTORE_EXECUTED",
      actor: rbac.auth.userEmail || rbac.auth.keyName || "Security Administrator",
      targetId: "SYSTEM",
      severity: "WARNING",
      details: {
        restoredTargets,
        restoredRules,
        exportedAt: body.exportedAt,
      },
    });

    return NextResponse.json({
      success: true,
      restored: true,
      message: `Database restored: ${restoredTargets} targets and ${restoredRules} custom rules processed.`,
      counts: {
        targets: restoredTargets,
        customRules: restoredRules,
      },
    });
  } catch {
    return NextResponse.json(
      { error: "Failed to validate backup bundle" },
      { status: 500 }
    );
  }
}
