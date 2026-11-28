import { NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { DEFAULT_ENTERPRISE_RULES } from "@/lib/scanner/customRulesEngine";
import { enforceRbac } from "@/lib/auth/rbac";
import { parseJsonBody } from "@/lib/api/apiResponse";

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
        severity: r.severity as any,
        matchType: r.matchType as any,
        targetHeader: r.targetHeader || undefined,
        pattern: r.pattern,
        remediation: r.remediation,
        enabled: r.enabled,
      })),
      totalRules: rules.length,
    });
  } catch (error: any) {
    return NextResponse.json({ error: error.message }, { status: 500 });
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

    if (action === "delete" && ruleId) {
      await prisma.customRule.delete({ where: { id: ruleId } }).catch(() => null);
      const allRules = await prisma.customRule.findMany({ orderBy: { createdAt: "desc" } });
      return NextResponse.json({ success: true, rules: allRules });
    }

    if (action === "create" && rule) {
      const created = await prisma.customRule.create({
        data: {
          name: rule.name || "Untitled Rule",
          description: rule.description || "",
          severity: rule.severity || "MEDIUM",
          matchType: rule.matchType || "header_missing",
          targetHeader: rule.targetHeader || null,
          pattern: rule.pattern || "",
          remediation: rule.remediation || "Apply enterprise standard security controls.",
          enabled: true,
        },
      });
      const allRules = await prisma.customRule.findMany({ orderBy: { createdAt: "desc" } });
      return NextResponse.json({ success: true, rule: created, rules: allRules });
    }

    return NextResponse.json({ error: "Invalid action" }, { status: 400 });
  } catch (error: any) {
    return NextResponse.json({ error: error.message }, { status: 500 });
  }
}
