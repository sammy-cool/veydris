import {
  ISecurityScannerPlugin,
  SecurityPluginContext,
  SecurityPluginExecutionResult,
  ScanFindingInput,
} from "@/lib/domain/ports";
import { prisma } from "@/lib/db/prisma";

export interface CustomSecurityRule {
  id: string;
  name: string;
  description: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
  matchType:
    | "header_missing"
    | "header_contains"
    | "header_not_contains"
    | "body_contains"
    | "status_code_equals"
    | "regex";
  targetHeader?: string;
  pattern: string;
  remediation: string;
  enabled: boolean;
  path?: string;
  method?: "GET" | "POST" | "PUT" | "DELETE" | "HEAD";
  headers?: Record<string, string>;
  body?: string;
}

export const DEFAULT_ENTERPRISE_RULES: CustomSecurityRule[] = [
  {
    id: "ent-rule-01",
    name: "Wildcard CORS with Credentials Disallowed",
    description: "Access-Control-Allow-Origin header must not be set to wildcard '*' when credentials or sensitive data are served.",
    severity: "HIGH",
    matchType: "header_contains",
    targetHeader: "access-control-allow-origin",
    pattern: "*",
    remediation: "Restrict Access-Control-Allow-Origin to trusted explicit origins rather than wildcard '*'.",
    enabled: true,
  },
  {
    id: "ent-rule-02",
    name: "Mandatory Permissions-Policy Header",
    description: "Enterprise compliance policy mandates the Permissions-Policy header to restrict camera, microphone, and geolocation APIs.",
    severity: "MEDIUM",
    matchType: "header_missing",
    targetHeader: "permissions-policy",
    pattern: "",
    remediation: "Add Permissions-Policy: camera=(), microphone=(), geolocation=() to server responses.",
    enabled: true,
  },
  {
    id: "ent-rule-03",
    name: "Information Disclosure: Server Version Banner",
    description: "Server response exposes granular runtime or OS version banners (e.g., Apache/2.4.41, nginx/1.18.0) facilitating attacker profiling.",
    severity: "LOW",
    matchType: "header_contains",
    targetHeader: "server",
    pattern: "/",
    remediation: "Configure server tokens to prod/minimal or strip the Server header completely in reverse proxy.",
    enabled: true,
  },
  {
    id: "ent-rule-04",
    name: "Internal Staging Artifact / Secret Leakage in Body",
    description: "Response HTML or API body exposes internal staging references, dev hostnames, or test credentials.",
    severity: "CRITICAL",
    matchType: "body_contains",
    pattern: "staging-internal-secret",
    remediation: "Sanitize response bodies and prevent internal environment keys from propagating to public perimeter responses.",
    enabled: true,
  },
];

/**
 * Parses a Nuclei-style vulnerability template (JSON or key-value YAML format)
 * into an internal CustomSecurityRule.
 */
export function parseNucleiStyleTemplate(raw: string): CustomSecurityRule {
  const trimmed = raw.trim();

  // 1. JSON Template format
  if (trimmed.startsWith("{")) {
    let data: Record<string, any>;
    try {
      const parsed = JSON.parse(trimmed);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new Error("Nuclei JSON template must be a JSON object");
      }
      data = parsed;
    } catch (err) {
      throw new Error(err instanceof Error ? `Invalid Nuclei JSON template: ${err.message}` : "Invalid Nuclei JSON template");
    }
    const info = data.info || {};
    const matcher = (data.matchers && data.matchers[0]) || {};

    let matchType: CustomSecurityRule["matchType"];
    let pattern = "";

    if (matcher.type === "status") {
      matchType = "status_code_equals";
      pattern = String((matcher.status && matcher.status[0]) || "200");
    } else if (matcher.type === "regex") {
      matchType = "regex";
      pattern = (matcher.regex && matcher.regex[0]) || "";
    } else if (matcher.part === "header") {
      matchType = "header_contains";
      pattern = (matcher.words && matcher.words[0]) || "";
    } else {
      matchType = "body_contains";
      pattern = (matcher.words && matcher.words[0]) || "";
    }

    return {
      id: data.id || `nuclei-${Date.now()}`,
      name: info.name || data.id || "Nuclei Policy Rule",
      description: info.description || "Community-defined vulnerability template rule",
      severity: (info.severity?.toUpperCase() as CustomSecurityRule["severity"]) || "HIGH",
      matchType,
      targetHeader: matcher.header,
      pattern,
      remediation: info.remediation || "Review server response and apply recommended security controls.",
      enabled: true,
    };
  }

  // 2. YAML-like key-value extractor
  const idMatch = trimmed.match(/^id:\s*(\S[^\r\n]*)$/m);
  const nameMatch = trimmed.match(/name:\s*(\S[^\r\n]*)$/m);
  const severityMatch = trimmed.match(/severity:\s*(\S[^\r\n]*)$/m);
  const descMatch = trimmed.match(/description:\s*(\S[^\r\n]*)$/m);
  const wordMatch = trimmed.match(/words:\s*\[?["']?([^"'\]\n]+)/m);

  return {
    id: idMatch ? idMatch[1].trim() : `custom-${Date.now()}`,
    name: nameMatch ? nameMatch[1].trim() : "Custom Imported Rule",
    description: descMatch ? descMatch[1].trim() : "Imported vulnerability template rule",
    severity: severityMatch
      ? (severityMatch[1].trim().toUpperCase() as CustomSecurityRule["severity"])
      : "HIGH",
    matchType: "body_contains",
    pattern: wordMatch ? wordMatch[1].trim() : "",
    remediation: "Apply vendor patching and security headers.",
    enabled: true,
  };
}

function hasNestedQuantifier(pattern: string): boolean {
  const groupQuantifierStack: boolean[] = [];
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i];
    if (ch === "\\") {
      i++;
      continue;
    }
    if (ch === "(") {
      groupQuantifierStack.push(false);
    } else if (
      (ch === "+" || ch === "*" || ch === "}") &&
      groupQuantifierStack.length > 0
    ) {
      groupQuantifierStack[groupQuantifierStack.length - 1] = true;
    } else if (ch === ")" && groupQuantifierStack.length > 0) {
      const innerHadQuantifier = groupQuantifierStack.pop()!;
      const next = pattern[i + 1];
      const outerHasQuantifier = next === "+" || next === "*" || next === "?" || next === "{";
      if (innerHadQuantifier && outerHasQuantifier) {
        return true;
      }
      if ((innerHadQuantifier || outerHasQuantifier) && groupQuantifierStack.length > 0) {
        groupQuantifierStack[groupQuantifierStack.length - 1] = true;
      }
    }
  }
  return false;
}

async function evaluateRuleCondition(
  rule: CustomSecurityRule,
  ruleHeaders: Headers,
  ruleStatus: number,
  ruleRes: Response,
  cachedBody: { text: string | null }
): Promise<{ triggered: boolean; evidence: string }> {
  async function getBody(): Promise<string> {
    if (cachedBody.text === null) {
      try {
        cachedBody.text = await ruleRes.text();
      } catch {
        cachedBody.text = "";
      }
    }
    return cachedBody.text;
  }

  const h = rule.targetHeader?.toLowerCase() || "";
  const headerVal = ruleHeaders.get(h) || "";

  switch (rule.matchType) {
    case "header_missing":
      if (!ruleHeaders.get(h)) {
        return { triggered: true, evidence: `Missing required enterprise security header: '${rule.targetHeader}'` };
      }
      break;

    case "header_contains":
      if (headerVal.toLowerCase().includes(rule.pattern.toLowerCase())) {
        return { triggered: true, evidence: `Header '${rule.targetHeader}' contains disallowed pattern '${rule.pattern}': ${headerVal}` };
      }
      break;

    case "header_not_contains":
      if (!headerVal.toLowerCase().includes(rule.pattern.toLowerCase())) {
        return { triggered: true, evidence: `Header '${rule.targetHeader}' is missing required pattern '${rule.pattern}' (actual: '${headerVal}')` };
      }
      break;

    case "status_code_equals":
      if (ruleStatus.toString() === rule.pattern.trim()) {
        return { triggered: true, evidence: `Endpoint responded with status ${ruleStatus}, matching alert condition ${rule.pattern}` };
      }
      break;

    case "body_contains": {
      const body = await getBody();
      if (body.toLowerCase().includes(rule.pattern.toLowerCase())) {
        const idx = body.toLowerCase().indexOf(rule.pattern.toLowerCase());
        const snippet = body.substring(Math.max(0, idx - 40), Math.min(body.length, idx + 80));
        return { triggered: true, evidence: `Body matched pattern '${rule.pattern}': ...${snippet.trim()}...` };
      }
      break;
    }

    case "regex": {
      const body = (await getBody()).slice(0, 100_000);
      if (rule.pattern.length > 256 || hasNestedQuantifier(rule.pattern)) {
        break;
      }
      try {
        const rx = new RegExp(rule.pattern, "i");
        const rxMatch = rx.exec(body);
        if (rxMatch) {
          return { triggered: true, evidence: `Response body matched regular expression '${rule.pattern}': ${rxMatch[0]}` };
        }
      } catch {}
      break;
    }
  }

  return { triggered: false, evidence: "" };
}

async function fetchCustomRuleTarget(
  rule: CustomSecurityRule,
  ctx: SecurityPluginContext
): Promise<{ res: Response; headers: Headers; status: number; bodyText: string | null } | null> {
  const baseUrl = new URL(ctx.targetUrl);
  const resolvedUrl = rule.path ? new URL(rule.path, baseUrl) : baseUrl;
  if (
    (resolvedUrl.protocol !== "http:" && resolvedUrl.protocol !== "https:") ||
    resolvedUrl.origin !== baseUrl.origin
  ) {
    return null;
  }
  const ruleTargetUrl = resolvedUrl.toString();
  const ruleMethod = rule.method || "GET";
  const ruleCtrl = new AbortController();
  const ruleTid = setTimeout(() => ruleCtrl.abort(), ctx.timeoutMs || 3500);
  try {
    const customRes = await fetch(ruleTargetUrl, {
      method: ruleMethod,
      signal: ruleCtrl.signal,
      redirect: "manual",
      headers: {
        "User-Agent": "Veydris-Enterprise-Policy-Scanner/1.0",
        ...(rule.headers || {}),
      },
      body: rule.body && ["POST", "PUT", "PATCH"].includes(ruleMethod) ? rule.body : undefined,
    });
    if (customRes) {
      return {
        res: customRes,
        headers: customRes.headers,
        status: customRes.status,
        bodyText: (await customRes.text()).slice(0, 1_000_000),
      };
    }
  } catch {
    // Ignore unreachable custom rule endpoints
  } finally {
    clearTimeout(ruleTid);
  }
  return null;
}

export class CustomRulesScannerPlugin implements ISecurityScannerPlugin {
  public name = "Custom Enterprise Rules Scanner";
  public id = "custom-enterprise-rules";
  public description = "Audits responses against custom user-defined enterprise compliance rules and data matchers.";
  private rules: CustomSecurityRule[];

  constructor(rules: CustomSecurityRule[] = DEFAULT_ENTERPRISE_RULES) {
    this.rules = rules;
  }

  public setRules(rules: CustomSecurityRule[]) {
    this.rules = rules;
  }

  public async execute(ctx: SecurityPluginContext): Promise<SecurityPluginExecutionResult> {
    const startTime = Date.now();
    const findings: ScanFindingInput[] = [];
    const logs: string[] = [];

    let activeRules = this.rules;

    // Attempt to load live rules persisted in SQLite
    try {
      const dbRules = await prisma.customRule.findMany({ where: { enabled: true } });
      if (dbRules && dbRules.length > 0) {
        activeRules = dbRules.map((r) => ({
          id: r.id,
          name: r.name,
          description: r.description,
          severity: r.severity as CustomSecurityRule["severity"],
          matchType: r.matchType as CustomSecurityRule["matchType"],
          targetHeader: r.targetHeader || undefined,
          pattern: r.pattern,
          remediation: r.remediation,
          enabled: r.enabled,
        }));
      }
    } catch {
      // Fallback to constructor rules if DB inaccessible during isolated unit testing
    }

    logs.push(`[CustomRules] Running ${activeRules.filter((r) => r.enabled).length} enabled enterprise security rules`);

    if (ctx.mockMode) {
      logs.push("[CustomRules] Running in simulated mock mode");
      return {
        pluginName: this.name,
        findings: [
          {
            title: "Information Disclosure: Server Version Banner",
            description: "Server response exposes granular runtime version banners.",
            severity: "LOW",
            affectedUrl: ctx.targetUrl,
            httpMethod: "GET",
            cweId: "CWE-200",
            cvssScore: 3.1,
            remediation: "Configure server tokens to prod/minimal or strip the Server header.",
            proofOfConcept: "Server: Apache/2.4.41 (Ubuntu)",
          },
        ],
        logs,
        durationMs: Date.now() - startTime,
      };
    }

    try {
      const targetParsed = new URL(ctx.targetUrl);
      if (targetParsed.protocol !== "http:" && targetParsed.protocol !== "https:") {
        logs.push(`[CustomRules] Invalid target protocol: ${targetParsed.protocol}`);
        return { pluginName: this.name, findings: [], logs, durationMs: Date.now() - startTime };
      }

      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), ctx.timeoutMs || 5000);
      let res: Response | null = null;
      try {
        res = await fetch(ctx.targetUrl, {
          method: "GET",
          signal: controller.signal,
          redirect: "manual",
          headers: { "User-Agent": "Veydris-Enterprise-Policy-Scanner/1.0" },
        }).catch(() => null);
      } finally {
        clearTimeout(timeoutId);
      }

      if (!res) {
        logs.push(`[CustomRules] Target ${ctx.targetUrl} unreachable`);
        return { pluginName: this.name, findings: [], logs, durationMs: Date.now() - startTime };
      }

      const headers = res.headers;
      const status = res.status;
      const cachedDefaultBody = { text: null as string | null };

      for (const rule of activeRules) {
        if (!rule.enabled) continue;

        let ruleRes = res;
        let ruleHeaders = headers;
        let ruleStatus = status;
        let cachedBody = cachedDefaultBody;
        const ruleTargetUrl = rule.path ? new URL(rule.path, ctx.targetUrl).toString() : ctx.targetUrl;
        const ruleMethod = rule.method || "GET";

        if (rule.path || rule.method || rule.headers || rule.body) {
          const customFetch = await fetchCustomRuleTarget(rule, ctx);
          if (!customFetch) continue;
          ruleRes = customFetch.res;
          ruleHeaders = customFetch.headers;
          ruleStatus = customFetch.status;
          cachedBody = { text: customFetch.bodyText };
        }

        const { triggered, evidence } = await evaluateRuleCondition(rule, ruleHeaders, ruleStatus, ruleRes, cachedBody);

        if (triggered) {
          logs.push(`[CustomRules] Rule triggered: ${rule.name}`);
          const cvssMap: Record<string, number> = {
            CRITICAL: 9.2,
            HIGH: 7.5,
            MEDIUM: 5.4,
            LOW: 3.1,
            INFO: 0.0,
          };

          findings.push({
            title: `[Policy] ${rule.name}`,
            description: `${rule.description}\n\nCondition triggered: ${evidence}`,
            severity: rule.severity,
            affectedUrl: ruleTargetUrl,
            httpMethod: ruleMethod,
            cweId: "CWE-16",
            cvssScore: cvssMap[rule.severity] || 5.0,
            remediation: rule.remediation,
            proofOfConcept: evidence,
          });
        }
      }
    } catch (err: unknown) {
      logs.push(`[CustomRules] Error evaluating rules: ${err instanceof Error ? err.message : String(err)}`);
    }

    return {
      pluginName: this.name,
      findings,
      logs,
      durationMs: Date.now() - startTime,
    };
  }
}
