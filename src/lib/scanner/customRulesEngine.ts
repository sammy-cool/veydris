import {
  ISecurityScannerPlugin,
  SecurityPluginContext,
  SecurityPluginExecutionResult,
  ScanFindingInput,
} from "@/lib/domain/ports";
import { prisma } from "@/lib/db/prisma";
import { safeScannerFetch, readBoundedText } from "@/lib/scanner/safeFetch";
import { CustomSecurityRule, DEFAULT_ENTERPRISE_RULES } from "@/lib/scanner/customRulesDefaults";

export type { CustomSecurityRule };
export { DEFAULT_ENTERPRISE_RULES };

interface NucleiTemplateJson {
  id?: string;
  info?: {
    name?: string;
    description?: string;
    severity?: string;
    remediation?: string;
  };
  matchers?: Array<{
    type?: string;
    part?: string;
    header?: string;
    status?: Array<number | string>;
    regex?: string[];
    words?: string[];
  }>;
}

/**
 * Parses a Nuclei-style vulnerability template (JSON or key-value YAML format)
 * into an internal CustomSecurityRule.
 */
export function parseNucleiStyleTemplate(raw: string): CustomSecurityRule {
  const trimmed = raw.trim();

  // 1. JSON Template format
  if (trimmed.startsWith("{")) {
    let data: NucleiTemplateJson;
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new Error("Nuclei JSON template must be a JSON object");
      }
      data = parsed as NucleiTemplateJson;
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
      (ch === "+" || ch === "*" || ch === "}" || ch === "|") &&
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
        cachedBody.text = await readBoundedText(ruleRes, 1_000_000);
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
      } catch {
        // Ignore invalid user-supplied regex patterns when evaluating response body
      }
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
  try {
    const customRes = await safeScannerFetch(
      ruleTargetUrl,
      {
        method: ruleMethod,
        headers: {
          "User-Agent": "Veydris-Enterprise-Policy-Scanner/1.0",
          ...(rule.headers || {}),
        },
        body: rule.body && ["POST", "PUT", "PATCH"].includes(ruleMethod) ? rule.body : undefined,
      },
      ctx.timeoutMs || 3500
    );
    return {
      res: customRes,
      headers: customRes.headers,
      status: customRes.status,
      bodyText: await readBoundedText(customRes, 1_000_000),
    };
  } catch {
    // Ignore unreachable or SSRF-blocked custom rule endpoints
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

    // Attempt to load live rules persisted in database for the active workspace
    try {
      const workspaceRules = await prisma.customRule.findMany({
        where: ctx.workspaceId ? { workspaceId: ctx.workspaceId } : undefined,
      });
      if (workspaceRules && workspaceRules.length > 0) {
        activeRules = workspaceRules
          .filter((r) => r.enabled)
          .map((r) => ({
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

      const res = await safeScannerFetch(
        ctx.targetUrl,
        {
          method: "GET",
          headers: { "User-Agent": "Veydris-Enterprise-Policy-Scanner/1.0" },
        },
        ctx.timeoutMs || 5000
      ).catch(() => null);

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
