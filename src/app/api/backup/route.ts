import { NextResponse } from "next/server";
import crypto from "crypto";
import { z } from "zod";
import { BRAND } from "@/config/brand";
import { APP_META } from "@/constants";
import { prisma } from "@/lib/db/prisma";
import { recordAuditEvent } from "@/lib/audit/auditLogger";
import { enforceRbac } from "@/lib/auth/rbac";
import { parseJsonBody } from "@/lib/api/apiResponse";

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

    const [
      targets,
      vulnerabilities,
      scanJobs,
      customRules,
      complianceAudits,
      auditLogs,
      webhookConfig,
    ] = await Promise.all([
      prisma.target.findMany({ take: 500 }),
      prisma.vulnerability.findMany({ take: 2000 }),
      prisma.scanJob.findMany({ take: 1000 }),
      prisma.customRule.findMany({ take: 500 }),
      prisma.complianceAudit.findMany({ take: 500 }),
      prisma.auditLog.findMany({ take: 500, orderBy: { timestamp: "desc" } }),
      prisma.webhookConfig.findFirst(),
    ]);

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

    // Log the backup operation in the audit trail
    await recordAuditEvent({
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
      },
    });
  } catch {
    return NextResponse.json(
      { error: "Failed to generate database backup" },
      { status: 500 }
    );
  }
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

    // Verify integrity checksum before deeper schema validation (if present)
    if (rawBody.checksum) {
      const rest = Object.fromEntries(
        Object.entries(rawBody).filter(([k]) => k !== "checksum" && k !== "action")
      );
      const computedHash = crypto
        .createHash("sha256")
        .update(JSON.stringify(rest))
        .digest("hex");
      if (rawBody.checksum !== computedHash) {
        return NextResponse.json(
          { error: "Backup integrity violation: SHA-256 checksum mismatch. Backup file may be corrupted or tampered." },
          { status: 400 }
        );
      }
    }

    const validatedBundle = backupBundleSchema.safeParse(rawBody);
    if (!validatedBundle.success) {
      return NextResponse.json(
        { error: "Invalid backup bundle schema", details: validatedBundle.error.flatten().fieldErrors },
        { status: 400 }
      );
    }
    const body = validatedBundle.data;

    // If action is "restore", require and verify integrity checksum before performing transactional restore
    if (body.action === "restore") {
      if (!body.checksum || typeof body.checksum !== "string") {
        return NextResponse.json(
          { error: "Backup integrity violation: SHA-256 checksum is required for restore." },
          { status: 400 }
        );
      }
      const { restoredTargets, restoredRules } = await prisma.$transaction(async (tx) => {
        let targetsCount = 0;
        let rulesCount = 0;

        if (Array.isArray(body.data.targets)) {
          for (const t of body.data.targets) {
            await tx.target.upsert({
              where: { url: t.url },
              update: {
                name: t.name,
                environment: t.environment || "production",
                securityScore: t.securityScore ?? 100,
                sslStatus: t.sslStatus || "Valid",
              },
              create: {
                name: t.name,
                url: t.url,
                environment: t.environment || "production",
                securityScore: t.securityScore ?? 100,
                sslStatus: t.sslStatus || "Valid",
              },
            });
            targetsCount++;
          }
        }

        if (Array.isArray(body.data.customRules)) {
          for (const r of body.data.customRules) {
            await tx.customRule.upsert({
              where: { id: r.id },
              update: {
                name: r.name,
                description: r.description || "",
                severity: r.severity || "HIGH",
                matchType: r.matchType || "header_missing",
                targetHeader: r.targetHeader || null,
                pattern: r.pattern,
                remediation: r.remediation || "",
                enabled: r.enabled ?? true,
              },
              create: {
                id: r.id,
                name: r.name,
                description: r.description || "",
                severity: r.severity || "HIGH",
                matchType: r.matchType || "header_missing",
                targetHeader: r.targetHeader || null,
                pattern: r.pattern,
                remediation: r.remediation || "",
                enabled: r.enabled ?? true,
              },
            });
            rulesCount++;
          }
        }

        return { restoredTargets: targetsCount, restoredRules: rulesCount };
      });

      await recordAuditEvent({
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
    }

    return NextResponse.json({
      success: true,
      restored: false,
      message: "Backup bundle validated successfully",
      validatedCounts: body.counts || {},
      exportedAt: body.exportedAt,
    });
  } catch {
    return NextResponse.json(
      { error: "Failed to validate backup bundle" },
      { status: 500 }
    );
  }
}
