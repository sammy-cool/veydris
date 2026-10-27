import { NextResponse } from "next/server";
import { DEFAULT_ENTERPRISE_RULES, CustomSecurityRule } from "@/lib/scanner/customRulesEngine";

// In-memory store initialized with defaults (in addition to client localStorage persistence)
let customRulesStore: CustomSecurityRule[] = [...DEFAULT_ENTERPRISE_RULES];

export async function GET() {
  return NextResponse.json({
    rules: customRulesStore,
    totalRules: customRulesStore.length,
  });
}

export async function POST(req: Request) {
  try {
    const body = await req.json();
    const { action, rule, ruleId } = body;

    if (action === "toggle") {
      customRulesStore = customRulesStore.map((r) =>
        r.id === ruleId ? { ...r, enabled: !r.enabled } : r
      );
      return NextResponse.json({ success: true, rules: customRulesStore });
    }

    if (action === "delete") {
      customRulesStore = customRulesStore.filter((r) => r.id !== ruleId);
      return NextResponse.json({ success: true, rules: customRulesStore });
    }

    if (action === "create" && rule) {
      const newRule: CustomSecurityRule = {
        id: `rule-${Date.now().toString(36)}`,
        name: rule.name || "Untitled Rule",
        description: rule.description || "",
        severity: rule.severity || "MEDIUM",
        matchType: rule.matchType || "header_missing",
        targetHeader: rule.targetHeader || "",
        pattern: rule.pattern || "",
        remediation: rule.remediation || "Apply enterprise standard security controls.",
        enabled: true,
      };

      customRulesStore.unshift(newRule);
      return NextResponse.json({ success: true, rule: newRule, rules: customRulesStore });
    }

    return NextResponse.json({ error: "Invalid action" }, { status: 400 });
  } catch (error: any) {
    return NextResponse.json({ error: error.message }, { status: 500 });
  }
}
