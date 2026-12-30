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

function parseNucleiJsonTemplate(trimmed: string): CustomSecurityRule {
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
  } else {
    matchType = matcher.part === "header" ? "header_contains" : "body_contains";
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

function parseNucleiYamlTemplate(trimmed: string): CustomSecurityRule {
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

/**
 * Parses a Nuclei-style vulnerability template (JSON or key-value YAML format)
 * into an internal CustomSecurityRule.
 */
export function parseNucleiStyleTemplate(raw: string): CustomSecurityRule {
  const trimmed = raw.trim();
  return trimmed.startsWith("{")
    ? parseNucleiJsonTemplate(trimmed)
    : parseNucleiYamlTemplate(trimmed);
}

const QUANTIFIER_CHARS = new Set(["+", "*", "{", "|"]);
const OUTER_QUANTIFIER_CHARS = new Set(["+", "*", "?", "{"]);

function evaluateGroupClosingQuantifier(
  groupQuantifierStack: boolean[],
  nextChar: string | undefined
): boolean {
  if (groupQuantifierStack.length === 0) return false;
  const innerHadQuantifier = groupQuantifierStack.pop()!;
  const outerHasQuantifier = Boolean(nextChar && OUTER_QUANTIFIER_CHARS.has(nextChar));
  if (innerHadQuantifier && outerHasQuantifier) return true;
  if ((innerHadQuantifier || outerHasQuantifier) && groupQuantifierStack.length > 0) {
    groupQuantifierStack[groupQuantifierStack.length - 1] = true;
  }
  return false;
}

interface QuantifierScanState {
  groupQuantifierStack: boolean[];
  inCharClass: boolean;
  prevWasQuantifier: boolean;
}

function advanceQuantifierCharState(pattern: string, i: number, state: QuantifierScanState): { nextIndex: number; nestedDetected: boolean } {
  const ch = pattern[i];
  if (ch === "\\") {
    state.prevWasQuantifier = false;
    return { nextIndex: i + 2, nestedDetected: false };
  }
  if (ch === "[" || ch === "]") {
    if (ch === "[") state.prevWasQuantifier = false;
    state.inCharClass = ch === "[";
    return { nextIndex: i + 1, nestedDetected: false };
  }
  if (state.inCharClass) {
    return { nextIndex: i + 1, nestedDetected: false };
  }

  const isQuant = QUANTIFIER_CHARS.has(ch) || ch === "?";
  if (isQuant && state.prevWasQuantifier && ch !== "?") {
    return { nextIndex: i + 1, nestedDetected: true };
  }
  state.prevWasQuantifier = ch === "+" || ch === "*";

  if (ch === "(") {
    state.groupQuantifierStack.push(false);
  } else if (QUANTIFIER_CHARS.has(ch) && state.groupQuantifierStack.length > 0) {
    state.groupQuantifierStack[state.groupQuantifierStack.length - 1] = true;
  } else if (ch === ")" && evaluateGroupClosingQuantifier(state.groupQuantifierStack, pattern[i + 1])) {
    return { nextIndex: i + 1, nestedDetected: true };
  }
  return { nextIndex: i + 1, nestedDetected: false };
}

export function hasNestedQuantifier(pattern: string): boolean {
  const state: QuantifierScanState = {
    groupQuantifierStack: [],
    inCharClass: false,
    prevWasQuantifier: false,
  };
  let i = 0;

  while (i < pattern.length) {
    const step = advanceQuantifierCharState(pattern, i, state);
    if (step.nestedDetected) return true;
    i = step.nextIndex;
  }

  // Also reject multiple ungrouped greedy wildcards (e.g. `.*.*.*c`, `.+.+.+`) that cause polynomial ReDoS backtracking
  let wildcardQuantifiers = 0;
  for (let idx = 0; idx + 1 < pattern.length; idx++) {
    if (pattern[idx] === "\\") {
      idx++;
      continue;
    }
    if (pattern[idx] === "." && (pattern[idx + 1] === "*" || pattern[idx + 1] === "+")) {
      wildcardQuantifiers++;
      if (wildcardQuantifiers >= 3) return true;
    }
  }
  return false;
}

async function readLazyBody(ruleRes: Response, cachedBody: { text: string | null }): Promise<string> {
  if (cachedBody.text === null) {
    try {
      cachedBody.text = await readBoundedText(ruleRes, 1_000_000);
    } catch {
      cachedBody.text = "";
    }
  }
  return cachedBody.text;
}

function evaluateBodyRegex(rule: CustomSecurityRule, body: string): { triggered: boolean; evidence: string } {
  const cleanPattern = rule.pattern.trim();
  if (!cleanPattern || cleanPattern.length > 256 || hasNestedQuantifier(cleanPattern)) {
    return { triggered: false, evidence: "" };
  }
  try {
    const rxMatch = new RegExp(cleanPattern, "i").exec(body.slice(0, 100_000));
    if (rxMatch) {
      return { triggered: true, evidence: `Response body matched regular expression '${cleanPattern}': ${rxMatch[0]}` };
    }
  } catch {
    // Ignore invalid user-supplied regex patterns when evaluating response body
  }
  return { triggered: false, evidence: "" };
}

function evaluateHeaderOrStatusRule(
  rule: CustomSecurityRule,
  ruleHeaders: Headers,
  ruleStatus: number
): { triggered: boolean; evidence: string } | null {
  const h = rule.targetHeader?.trim().toLowerCase() || "";
  const checksHeader = rule.matchType.startsWith("header_");
  if (checksHeader && !/^[!#$%&'*+.^_\x60|~0-9a-z-]+$/.test(h)) return { triggered: false, evidence: "" };
  const headerVal = checksHeader ? ruleHeaders.get(h) || "" : "";
  const pattern = rule.pattern;

  if (rule.matchType === "header_missing") {
    return { triggered: !headerVal, evidence: `Missing required enterprise security header: '${rule.targetHeader}'` };
  }
  if (rule.matchType === "status_code_equals") {
    return ruleStatus.toString() === pattern.trim()
      ? { triggered: true, evidence: `Endpoint responded with status ${ruleStatus}, matching alert condition ${pattern}` }
      : { triggered: false, evidence: "" };
  }
  if (!pattern) {
    return { triggered: false, evidence: "" };
  }
  if (rule.matchType === "header_contains") {
    return headerVal.toLowerCase().includes(pattern.toLowerCase())
      ? { triggered: true, evidence: `Header '${rule.targetHeader}' contains disallowed pattern '${pattern}': ${headerVal}` }
      : { triggered: false, evidence: "" };
  }
  if (rule.matchType === "header_not_contains") {
    return !headerVal.toLowerCase().includes(pattern.toLowerCase())
      ? { triggered: true, evidence: `Header '${rule.targetHeader}' is missing required pattern '${pattern}' (actual: '${headerVal}')` }
      : { triggered: false, evidence: "" };
  }
  return null;
}

async function evaluateRuleCondition(
  rule: CustomSecurityRule,
  ruleHeaders: Headers,
  ruleStatus: number,
  ruleRes: Response,
  cachedBody: { text: string | null }
): Promise<{ triggered: boolean; evidence: string }> {
  const headerOutcome = evaluateHeaderOrStatusRule(rule, ruleHeaders, ruleStatus);
  if (headerOutcome) return headerOutcome;

  const pattern = rule.pattern;
  const body = await readLazyBody(ruleRes, cachedBody);
  if (rule.matchType === "body_contains") {
    const idx = body.toLowerCase().indexOf(pattern.toLowerCase());
    if (idx !== -1) {
      const snippet = body.substring(Math.max(0, idx - 40), Math.min(body.length, idx + 80));
      return { triggered: true, evidence: `Body matched pattern '${pattern}': ...${snippet.trim()}...` };
    }
    return { triggered: false, evidence: "" };
  }
  if (rule.matchType === "regex") {
    return evaluateBodyRegex(rule, body);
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
        signal: ctx.signal,
        headers: {
          "User-Agent": "Veydris-Enterprise-Policy-Scanner/1.0",
          ...(rule.headers || {}),
        },
        body: rule.body && ["POST", "PUT", "PATCH"].includes(ruleMethod) ? rule.body : undefined,
      },
      ctx.timeoutMs || 3500
    );
    const bodyNeeded = rule.matchType === "body_contains" || rule.matchType === "regex";
    const bodyText = bodyNeeded ? await readBoundedText(customRes, 1_000_000) : "";
    if (!bodyNeeded) {
      await customRes.body?.cancel().catch(() => {});
    }
    return {
      res: customRes,
      headers: customRes.headers,
      status: customRes.status,
      bodyText,
    };
  } catch {
    // Ignore unreachable or SSRF-blocked custom rule endpoints
  }
  return null;
}

const CUSTOM_RULE_CVSS: Record<string, number> = {
  CRITICAL: 9.2,
  HIGH: 7.5,
  MEDIUM: 5.4,
  LOW: 3.1,
  INFO: 0.0,
};

async function loadActiveRules(
  fallbackRules: CustomSecurityRule[],
  workspaceId?: string
): Promise<CustomSecurityRule[]> {
  if (!workspaceId) return fallbackRules;
  try {
    const workspaceRules = await prisma.customRule.findMany({ where: { workspaceId } });
    if (!workspaceRules || workspaceRules.length === 0) return fallbackRules;
    return workspaceRules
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
  } catch (err) {
    console.warn("[CustomRules] DB load failed, falling back to default rules:", err instanceof Error ? err.message : err);
    return fallbackRules;
  }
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

    if (ctx.signal?.aborted) return { pluginName: this.name, findings, logs, durationMs: Date.now() - startTime };
    const activeRules = (await loadActiveRules(this.rules, ctx.workspaceId)).filter((r) => r.enabled);
    if (ctx.signal?.aborted) return { pluginName: this.name, findings, logs, durationMs: Date.now() - startTime };
    logs.push(`[CustomRules] Running ${activeRules.length} enabled enterprise security rules`);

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

    if (activeRules.length === 0) return { pluginName: this.name, findings, logs, durationMs: Date.now() - startTime };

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
          signal: ctx.signal,
          headers: { "User-Agent": "Veydris-Enterprise-Policy-Scanner/1.0" },
        },
        ctx.timeoutMs || 5000
      ).catch(() => null);

      if (!res) {
        logs.push(`[CustomRules] Target ${ctx.targetUrl} unreachable`);
        return { pluginName: this.name, findings: [], logs, durationMs: Date.now() - startTime };
      }

      const cachedDefaultBody = { text: null as string | null };
      try {
        for (const rule of activeRules) {
          if (ctx.signal?.aborted) break;
          await this.evaluateSingleRule(rule, res, cachedDefaultBody, ctx, findings, logs);
        }
      } finally {
        if (cachedDefaultBody.text === null) {
          await res.body?.cancel().catch(() => {});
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

  private async evaluateSingleRule(
    rule: CustomSecurityRule,
    defaultRes: Response,
    cachedDefaultBody: { text: string | null },
    ctx: SecurityPluginContext,
    findings: ScanFindingInput[],
    logs: string[]
  ): Promise<void> {
    let ruleTargetUrl = ctx.targetUrl;
    if (rule.path) {
      try {
        ruleTargetUrl = new URL(rule.path, ctx.targetUrl).toString();
      } catch {
        logs.push(`[CustomRules] Skipping rule '${rule.name}': invalid path '${rule.path}'`);
        return;
      }
    }

    let ruleRes = defaultRes;
    let ruleHeaders = defaultRes.headers;
    let ruleStatus = defaultRes.status;
    let cachedBody = cachedDefaultBody;

    if (rule.path || rule.method || rule.headers || rule.body) {
      const customFetch = await fetchCustomRuleTarget(rule, ctx);
      if (!customFetch) return;
      ruleRes = customFetch.res;
      ruleHeaders = customFetch.headers;
      ruleStatus = customFetch.status;
      cachedBody = { text: customFetch.bodyText };
    }

    const { triggered, evidence } = await evaluateRuleCondition(rule, ruleHeaders, ruleStatus, ruleRes, cachedBody);
    if (!triggered || ctx.signal?.aborted) return;

    logs.push(`[CustomRules] Rule triggered: ${rule.name}`);
    findings.push({
      title: `[Policy] ${rule.name}`,
      description: `${rule.description}\n\nCondition triggered: ${evidence}`,
      severity: rule.severity,
      affectedUrl: ruleTargetUrl,
      httpMethod: rule.method || "GET",
      cweId: "CWE-16",
      cvssScore: CUSTOM_RULE_CVSS[rule.severity] ?? 5.0,
      remediation: rule.remediation,
      proofOfConcept: evidence,
    });
  }
}
