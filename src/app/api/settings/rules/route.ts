import { NextResponse } from "next/server";
import { z } from "zod";
import { prisma } from "@/lib/db/prisma";
import { DEFAULT_ENTERPRISE_RULES, CustomSecurityRule } from "@/lib/scanner/customRulesEngine";
import { enforceRbac } from "@/lib/auth/rbac";
import { parseJsonBody, isPrismaNotFoundError } from "@/lib/api/apiResponse";
import { recordAuditEvent } from "@/lib/audit/auditLogger";

const createCustomRuleSchema = z.object({
  name: z.string().trim().min(1, "Rule name is required").max(120),
  description: z.string().trim().max(500).optional().default(""),
  severity: z.enum(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]).optional().default("MEDIUM"),
  matchType: z.string().trim().min(1).max(60).optional().default("header_missing"),
  targetHeader: z.string().trim().max(120).nullable().optional(),
  pattern: z.string().max(500).optional().default(""),
  remediation: z.string().trim().max(1000).optional().default("Apply enterprise standard security controls."),
});

async function ensureDefaultRules() {
  const count = await prisma.customRule.count();
  if (count === 0) {
    for (const rule of DEFAULT_ENTERPRISE_RULES) {
      await prisma.customRule.create({
        data: {
          id: rule.id,
          name: rule.name,
          description: rule.description,
          severity: rule.severity,
          matchType: rule.matchType,
          targetHeader: rule.targetHeader || null,
          pattern: rule.pattern,
          remediation: rule.remediation,
          enabled: rule.enabled,
        },
      });
    }
  }
}

export async function GET(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR", "AUDITOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    await ensureDefaultRules();
    const rules = await prisma.customRule.findMany({
      orderBy: { createdAt: "desc" },
    });
    return NextResponse.json({
      rules: rules.map((r) => ({
        id: r.id,
        name: r.name,
        description: r.description,
        severity: r.severity as CustomSecurityRule["severity"],
        matchType: r.matchType as CustomSecurityRule["matchType"],
        targetHeader: r.targetHeader || undefined,
        pattern: r.pattern,
        remediation: r.remediation,
        enabled: r.enabled,
      })),
      totalRules: rules.length,
    });
  } catch {
    return NextResponse.json({ error: "Failed to load custom rules" }, { status: 500 });
  }
}

export async function POST(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    await ensureDefaultRules();
    const parsedBody = await parseJsonBody<Record<string, any>>(req);
    if (!parsedBody.ok) return parsedBody.response;
    const { action, rule, ruleId } = parsedBody.data;

    if (action === "toggle" && ruleId) {
      const existing = await prisma.customRule.findUnique({ where: { id: ruleId } });
      if (!existing) {
        return NextResponse.json({ error: "Rule not found" }, { status: 404 });
      }
      await prisma.customRule.update({
        where: { id: ruleId },
        data: { enabled: !existing.enabled },
      });
      const allRules = await prisma.customRule.findMany({ orderBy: { createdAt: "desc" } });
      return NextResponse.json({ success: true, rules: allRules });
    }

    if (action === "delete" && typeof ruleId === "string" && ruleId.trim()) {
      try {
        await prisma.customRule.delete({ where: { id: ruleId.trim() } });
      } catch (err) {
        if (isPrismaNotFoundError(err)) {
          return NextResponse.json({ error: "Custom rule not found" }, { status: 404 });
        }
        throw err;
      }
      await recordAuditEvent({
        actor: rbac.auth.userEmail || rbac.auth.keyName || "admin",
        action: "CUSTOM_RULE_DELETED",
        targetId: ruleId.trim(),
        severity: "WARNING",
        details: { ruleId: ruleId.trim() },
      });
      const allRules = await prisma.customRule.findMany({ orderBy: { createdAt: "desc" } });
      return NextResponse.json({ success: true, rules: allRules });
    }

    if (action === "create" && rule) {
      const validated = createCustomRuleSchema.safeParse(rule);
      if (!validated.success) {
        return NextResponse.json(
          { error: validated.error.issues[0]?.message || "Invalid custom rule payload" },
          { status: 400 }
        );
      }
      const data = validated.data;
      const created = await prisma.customRule.create({
        data: {
          name: data.name,
          description: data.description,
          severity: data.severity,
          matchType: data.matchType,
          targetHeader: data.targetHeader || null,
          pattern: data.pattern,
          remediation: data.remediation,
          enabled: true,
        },
      });
      await recordAuditEvent({
        actor: rbac.auth.userEmail || rbac.auth.keyName || "admin",
        action: "CUSTOM_RULE_CREATED",
        targetId: created.id,
        targetName: created.name,
        severity: "INFO",
        details: { severity: created.severity, matchType: created.matchType },
      });
      const allRules = await prisma.customRule.findMany({ orderBy: { createdAt: "desc" } });
      return NextResponse.json({ success: true, rule: created, rules: allRules }, { status: 201 });
    }

    return NextResponse.json({ error: "Invalid action" }, { status: 400 });
  } catch {
    return NextResponse.json({ error: "Failed to update custom rules" }, { status: 500 });
  }
}
