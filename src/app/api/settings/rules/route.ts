import { NextResponse } from "next/server";
import { z } from "zod";
import { CustomSecurityRule } from "@/lib/scanner/customRulesDefaults";
import { hasNestedQuantifier } from "@/lib/scanner/customRulesEngine";
import { enforceRbac } from "@/lib/auth/rbac";
import { parseJsonBody, isPrismaNotFoundError } from "@/lib/api/apiResponse";
import { recordAuditEvent } from "@/lib/audit/auditLogger";
import {
  ensureDefaultCustomRules,
  listCustomRules,
  toggleCustomRuleById,
  deleteCustomRuleById,
  createCustomRuleRecord,
} from "@/lib/repositories/settingsRepository";

const createCustomRuleSchema = z.object({
  name: z.string().trim().min(1, "Rule name is required").max(120),
  description: z.string().trim().max(500).optional().default(""),
  severity: z.enum(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]).optional().default("MEDIUM"),
  matchType: z
    .enum(["header_missing", "header_contains", "header_not_contains", "body_contains", "status_code_equals"])
    .optional()
    .default("header_missing"),
  targetHeader: z.string().trim().max(120).nullable().optional(),
  pattern: z.string().max(500).optional().default(""),
  remediation: z.string().trim().max(1000).optional().default("Apply enterprise standard security controls."),
});

export async function GET(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR", "AUDITOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    await ensureDefaultCustomRules(rbac.auth.workspaceId);
    const rules = await listCustomRules(rbac.auth.workspaceId);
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

async function handleDeleteRule(workspaceId: string, ruleId: string, actor: string) {
  try {
    await deleteCustomRuleById(ruleId, workspaceId);
  } catch (err) {
    if (isPrismaNotFoundError(err)) {
      return NextResponse.json({ error: "Custom rule not found" }, { status: 404 });
    }
    throw err;
  }
  await recordAuditEvent({
    workspaceId,
    actor,
    action: "CUSTOM_RULE_DELETED",
    targetId: ruleId,
    severity: "WARNING",
    details: { ruleId },
  });
  const allRules = await listCustomRules(workspaceId);
  return NextResponse.json({ success: true, rules: allRules });
}

async function handleCreateRule(workspaceId: string, rawRule: unknown, actor: string) {
  const validated = createCustomRuleSchema.safeParse(rawRule);
  if (!validated.success) {
    return NextResponse.json(
      { error: validated.error.issues[0]?.message || "Invalid custom rule payload" },
      { status: 400 }
    );
  }
  const data = validated.data;
  if (data.matchType === "body_contains" && data.pattern && hasNestedQuantifier(data.pattern.trim())) {
    return NextResponse.json(
      { error: "Invalid regex pattern: nested quantifiers are rejected to prevent ReDoS." },
      { status: 400 }
    );
  }
  const created = await createCustomRuleRecord({
    workspaceId,
    name: data.name,
    description: data.description,
    severity: data.severity,
    matchType: data.matchType,
    targetHeader: data.targetHeader || null,
    pattern: data.pattern,
    remediation: data.remediation,
  });
  await recordAuditEvent({
    workspaceId,
    actor,
    action: "CUSTOM_RULE_CREATED",
    targetId: created.id,
    targetName: created.name,
    severity: "INFO",
    details: { severity: created.severity, matchType: created.matchType },
  });
  const allRules = await listCustomRules(workspaceId);
  return NextResponse.json({ success: true, rule: created, rules: allRules }, { status: 201 });
}

export async function POST(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    await ensureDefaultCustomRules(rbac.auth.workspaceId);
    const parsedBody = await parseJsonBody<Record<string, unknown>>(req);
    if (!parsedBody.ok) return parsedBody.response;
    const { action, rule, ruleId } = parsedBody.data;
    const actor = rbac.auth.userEmail || rbac.auth.keyName || "admin";

    if (action === "toggle" && typeof ruleId === "string" && ruleId.trim()) {
      const allRules = await toggleCustomRuleById(ruleId.trim(), rbac.auth.workspaceId);
      if (!allRules) {
        return NextResponse.json({ error: "Rule not found" }, { status: 404 });
      }
      return NextResponse.json({ success: true, rules: allRules });
    }

    if (action === "delete" && typeof ruleId === "string" && ruleId.trim()) {
      return await handleDeleteRule(rbac.auth.workspaceId, ruleId.trim(), actor);
    }

    if (action === "create" && rule) {
      return await handleCreateRule(rbac.auth.workspaceId, rule, actor);
    }

    return NextResponse.json({ error: "Invalid action" }, { status: 400 });
  } catch {
    return NextResponse.json({ error: "Failed to update custom rules" }, { status: 500 });
  }
}
