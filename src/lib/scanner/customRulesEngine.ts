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
    const data = JSON.parse(trimmed);
    const info = data.info || {};
    const matcher = (data.matchers && data.matchers[0]) || {};

    let matchType: CustomSecurityRule["matchType"] = "body_contains";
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
      severity: (info.severity?.toUpperCase() as any) || "HIGH",
      matchType,
      targetHeader: matcher.header,
      pattern,
      remediation: info.remediation || "Review server response and apply recommended security controls.",
      enabled: true,
    };
  }

  // 2. YAML-like key-value extractor
  const idMatch = trimmed.match(/^id:\s*(.+)$/m);
  const nameMatch = trimmed.match(/name:\s*(.+)$/m);
  const severityMatch = trimmed.match(/severity:\s*(.+)$/m);
  const descMatch = trimmed.match(/description:\s*(.+)$/m);
  const wordMatch = trimmed.match(/words:\s*\[?["']?([^"'\]\n]+)/m);

  return {
    id: idMatch ? idMatch[1].trim() : `custom-${Date.now()}`,
    name: nameMatch ? nameMatch[1].trim() : "Custom Imported Rule",
    description: descMatch ? descMatch[1].trim() : "Imported vulnerability template rule",
    severity: severityMatch
      ? (severityMatch[1].trim().toUpperCase() as any)
      : "HIGH",
    matchType: "body_contains",
    pattern: wordMatch ? wordMatch[1].trim() : "",
    remediation: "Apply vendor patching and security headers.",
    enabled: true,
  };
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

    // Attempt to load live rules persisted in SQLite
    try {
      const dbRules = await prisma.customRule.findMany({ where: { enabled: true } });
      if (dbRules && dbRules.length > 0) {
        this.rules = dbRules.map((r) => ({
          id: r.id,
          name: r.name,
          description: r.description,
          severity: r.severity as any,
          matchType: r.matchType as any,
          targetHeader: r.targetHeader || undefined,
          pattern: r.pattern,
          remediation: r.remediation,
          enabled: r.enabled,
        }));
      }
    } catch {
      // Fallback to constructor rules if DB inaccessible during isolated unit testing
    }

    logs.push(`[CustomRules] Running ${this.rules.filter((r) => r.enabled).length} enabled enterprise security rules`);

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
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), ctx.timeoutMs || 5000);

      const res = await fetch(ctx.targetUrl, {
        method: "GET",
        signal: controller.signal,
        headers: { "User-Agent": "Veydris-Enterprise-Policy-Scanner/1.0" },
      }).catch(() => null);

      clearTimeout(timeoutId);

      if (!res) {
        logs.push(`[CustomRules] Target ${ctx.targetUrl} unreachable`);
        return { pluginName: this.name, findings: [], logs, durationMs: Date.now() - startTime };
      }

      const headers = res.headers;
      const status = res.status;
      let bodyText: string | null = null;

      for (const rule of this.rules) {
        if (!rule.enabled) continue;

        let triggered = false;
        let evidence = "";

        switch (rule.matchType) {
          case "header_missing": {
            const h = rule.targetHeader?.toLowerCase() || "";
            if (!headers.get(h)) {
              triggered = true;
              evidence = `Missing required enterprise security header: '${rule.targetHeader}'`;
            }
            break;
          }

          case "header_contains": {
            const h = rule.targetHeader?.toLowerCase() || "";
            const val = headers.get(h) || "";
            if (val.toLowerCase().includes(rule.pattern.toLowerCase())) {
              triggered = true;
              evidence = `Header '${rule.targetHeader}' contains disallowed pattern '${rule.pattern}': ${val}`;
            }
            break;
          }

          case "header_not_contains": {
            const h = rule.targetHeader?.toLowerCase() || "";
            const val = headers.get(h) || "";
            if (!val.toLowerCase().includes(rule.pattern.toLowerCase())) {
              triggered = true;
              evidence = `Header '${rule.targetHeader}' is missing required pattern '${rule.pattern}' (actual: '${val}')`;
            }
            break;
          }

          case "status_code_equals": {
            if (status.toString() === rule.pattern.trim()) {
              triggered = true;
              evidence = `Endpoint responded with status ${status}, matching alert condition ${rule.pattern}`;
            }
            break;
          }

          case "body_contains": {
            if (bodyText === null) {
              try {
                bodyText = await res.text();
              } catch {
                bodyText = "";
              }
            }
            if (bodyText.toLowerCase().includes(rule.pattern.toLowerCase())) {
              triggered = true;
              const idx = bodyText.toLowerCase().indexOf(rule.pattern.toLowerCase());
              const snippet = bodyText.substring(Math.max(0, idx - 40), Math.min(bodyText.length, idx + 80));
              evidence = `Body matched pattern '${rule.pattern}': ...${snippet.trim()}...`;
            }
            break;
          }

          case "regex": {
            if (bodyText === null) {
              try {
                bodyText = await res.text();
              } catch {
                bodyText = "";
              }
            }
            try {
              const rx = new RegExp(rule.pattern, "i");
              const rxMatch = rx.exec(bodyText);
              if (rxMatch) {
                triggered = true;
                evidence = `Response body matched regular expression '${rule.pattern}': ${rxMatch[0]}`;
              }
            } catch {}
            break;
          }
        }

        if (triggered) {
          logs.push(`[CustomRules] Rule triggered: ${rule.name}`);
          const cvssMap = {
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
            affectedUrl: ctx.targetUrl,
            httpMethod: "GET",
            cweId: "CWE-16",
            cvssScore: cvssMap[rule.severity] || 5.0,
            remediation: rule.remediation,
            proofOfConcept: evidence,
          });
        }
      }
    } catch (err: any) {
      logs.push(`[CustomRules] Error evaluating rules: ${err.message}`);
    }

    return {
      pluginName: this.name,
      findings,
      logs,
      durationMs: Date.now() - startTime,
    };
  }
}
