import crypto from "node:crypto";
import { BRAND } from "@/config/brand";

export type WafFormat = "modsecurity" | "nginx" | "cloudflare" | "all";

export interface WafVulnerabilityInput {
  id?: string;
  title: string;
  category?: string;
  severity?: string;
  cweId?: string | null;
  affectedUrl?: string;
  description?: string;
}

export interface WafRuleBundle {
  vulnerabilityTitle: string;
  ruleCategory: string;
  ruleId: number;
  cweId: string;
  targetPath: string;
  modsecurity: string;
  nginx: string;
  cloudflare: string;
}

type RuleKind =
  | "SQLI"
  | "XSS"
  | "EXPOSURE"
  | "HEADERS"
  | "CORS"
  | "SSRF"
  | "BRUTE_FORCE"
  | "GENERIC";

interface RuleTemplate {
  kind: RuleKind;
  label: string;
  modsecurity: (ctx: RuleContext) => string;
  nginx: (ctx: RuleContext) => string;
  cloudflare: (ctx: RuleContext) => string;
}

interface RuleContext {
  ruleId: number;
  safeTitle: string;
  cweId: string;
  severity: string;
  path: string;
  escapedPath: string;
}

function sanitizeHeaderValue(value: string): string {
  return value.replaceAll(/["\\\r\n;]/g, " ").trim().slice(0, 120);
}

function sanitizePathForRule(rawPath: string): string {
  const stripped = rawPath
    .split("?")[0]
    ?.replaceAll(/["\\;{}\s]/g, "")
    .trim();
  if (!stripped) return "/";
  return stripped.startsWith("/") ? stripped.slice(0, 200) : `/${stripped.slice(0, 199)}`;
}

function extractTargetPath(affectedUrl?: string): string {
  if (!affectedUrl) return "/";
  try {
    if (/^https?:\/\//i.test(affectedUrl)) {
      return sanitizePathForRule(new URL(affectedUrl).pathname || "/");
    }
  } catch {
    // Fallback to raw path extraction
  }
  return sanitizePathForRule(affectedUrl);
}

function escapeRegexLiteral(input: string): string {
  return input.replaceAll(/[.*+?^${}()|[\]\\]/g, String.raw`\$&`);
}

function computeDeterministicRuleId(input: WafVulnerabilityInput): number {
  const seed = `${input.id || ""}:${input.title}:${input.cweId || ""}:${input.affectedUrl || ""}`;
  const hash = crypto.createHash("sha256").update(seed).digest();
  const offset = hash.readUInt16BE(0) % 49000;
  return 950000 + offset;
}

function classifyVulnerability(input: WafVulnerabilityInput): RuleKind {
  const haystack = `${input.title} ${input.category || ""} ${input.cweId || ""} ${input.description || ""}`.toLowerCase();
  if (haystack.includes("sql") || haystack.includes("cwe-89")) return "SQLI";
  if (haystack.includes("xss") || haystack.includes("cross-site scripting") || haystack.includes("cwe-79")) return "XSS";
  if (
    haystack.includes(".env") ||
    haystack.includes(".git") ||
    haystack.includes("traversal") ||
    haystack.includes("exposure") ||
    haystack.includes("cwe-22") ||
    haystack.includes("cwe-200")
  ) {
    return "EXPOSURE";
  }
  if (
    haystack.includes("csp") ||
    haystack.includes("hsts") ||
    haystack.includes("x-frame") ||
    haystack.includes("header") ||
    haystack.includes("cwe-693")
  ) {
    return "HEADERS";
  }
  if (haystack.includes("cors") || haystack.includes("cwe-942")) return "CORS";
  if (haystack.includes("ssrf") || haystack.includes("cwe-918")) return "SSRF";
  if (haystack.includes("brute") || haystack.includes("rate limit") || haystack.includes("cwe-307")) {
    return "BRUTE_FORCE";
  }
  return "GENERIC";
}

const RULE_TEMPLATES: Record<RuleKind, RuleTemplate> = {
  SQLI: {
    kind: "SQLI",
    label: "SQL Injection Virtual Patch (CWE-89)",
    modsecurity: (ctx) =>
      [
        `# Veydris Virtual Patch: ${ctx.safeTitle} (${ctx.cweId})`,
        `SecRule REQUEST_URI "@beginsWith ${ctx.path}" \\`,
        `  "id:${ctx.ruleId},phase:2,deny,status:403,log,t:none,t:urlDecodeUni,t:lowercase,\\`,
        `  msg:'Veydris Virtual Patch: SQL Injection blocked on ${ctx.path}',\\`,
        `  tag:'veydris/virtual-patch',tag:'${ctx.cweId}',severity:'${ctx.severity}',chain"`,
        `  SecRule ARGS|ARGS_NAMES|REQUEST_BODY "@rx (?:union\\s+all\\s+select|union\\s+select|select\\s+.*\\s+from|sleep\\s*\\(|benchmark\\s*\\(|or\\s+1\\s*=\\s*1)" \\`,
        `    "t:urlDecodeUni,t:lowercase"`,
      ].join("\n"),
    nginx: (ctx) =>
      [
        `# Veydris Virtual Patch: ${ctx.safeTitle} (${ctx.cweId})`,
        `location ^~ ${ctx.path} {`,
        `  if ($query_string ~* "(union(\\s|%20)+select|sleep\\(|benchmark\\(|or(\\s|%20)+1=1)") {`,
        `    return 403;`,
        `  }`,
        `  proxy_pass http://app_upstream;`,
        `}`,
      ].join("\n"),
    cloudflare: (ctx) =>
      `# Veydris Virtual Patch (${ctx.cweId}) - Action: Block\n` +
      `(http.request.uri.path contains "${ctx.path}" and (lower(http.request.uri.query) contains "union select" or lower(http.request.uri.query) contains "sleep(" or lower(http.request.uri.query) contains "1=1"))`,
  },
  XSS: {
    kind: "XSS",
    label: "Cross-Site Scripting Virtual Patch (CWE-79)",
    modsecurity: (ctx) =>
      [
        `# Veydris Virtual Patch: ${ctx.safeTitle} (${ctx.cweId})`,
        `SecRule REQUEST_URI "@beginsWith ${ctx.path}" \\`,
        `  "id:${ctx.ruleId},phase:2,deny,status:403,log,t:none,t:urlDecodeUni,t:lowercase,\\`,
        `  msg:'Veydris Virtual Patch: XSS payload blocked on ${ctx.path}',\\`,
        `  tag:'veydris/virtual-patch',tag:'${ctx.cweId}',severity:'${ctx.severity}',chain"`,
        `  SecRule ARGS|REQUEST_BODY "@rx (?:<\\s*script|onerror\\s*=|onload\\s*=|javascript:)" \\`,
        `    "t:urlDecodeUni,t:lowercase"`,
      ].join("\n"),
    nginx: (ctx) =>
      [
        `# Veydris Virtual Patch: ${ctx.safeTitle} (${ctx.cweId})`,
        `location ^~ ${ctx.path} {`,
        `  if ($request_uri ~* "(<script|javascript:|onerror=|onload=)") {`,
        `    return 403;`,
        `  }`,
        `  add_header Content-Security-Policy "default-src 'self'; object-src 'none'; frame-ancestors 'none';" always;`,
        `  proxy_pass http://app_upstream;`,
        `}`,
      ].join("\n"),
    cloudflare: (ctx) =>
      `# Veydris Virtual Patch (${ctx.cweId}) - Action: Block\n` +
      `(http.request.uri.path contains "${ctx.path}" and (lower(http.request.uri.query) contains "<script" or lower(http.request.uri.query) contains "onload=" or lower(http.request.uri.query) contains "javascript:"))`,
  },
  EXPOSURE: {
    kind: "EXPOSURE",
    label: "Sensitive File & Path Traversal Shield (CWE-22 / CWE-200)",
    modsecurity: (ctx) => {
      const specificPathExpr = ctx.path !== "/" ? `|${ctx.escapedPath}` : "";
      return [
        `# Veydris Virtual Patch: ${ctx.safeTitle} (${ctx.cweId})`,
        `SecRule REQUEST_URI "@rx (?:\\.\\./|\\.git/|\\.env|wp-config\\.php|\\.bak$${specificPathExpr})" \\`,
        `  "id:${ctx.ruleId},phase:1,deny,status:403,log,t:none,t:urlDecodeUni,t:lowercase,\\`,
        `  msg:'Veydris Virtual Patch: Sensitive path / traversal blocked',\\`,
        `  tag:'veydris/virtual-patch',tag:'${ctx.cweId}',severity:'${ctx.severity}'"`,
      ].join("\n");
    },
    nginx: (ctx) =>
      [
        `# Veydris Virtual Patch: ${ctx.safeTitle} (${ctx.cweId})`,
        `location ~* "(\\.\\./|/\\.git|/\\.env|wp-config\\.php|\\.bak$)" {`,
        `  deny all;`,
        `  return 403;`,
        `}`,
      ].join("\n"),
    cloudflare: (ctx) => {
      const specificClause = ctx.path !== "/" ? ` or http.request.uri.path eq "${ctx.path}"` : "";
      return (
        `# Veydris Virtual Patch (${ctx.cweId}) - Action: Block\n` +
        `(http.request.uri.path contains "/.git" or http.request.uri.path contains "/.env" or http.request.uri.path contains "../"${specificClause})`
      );
    },
  },
  HEADERS: {
    kind: "HEADERS",
    label: "Security Headers Hardening Virtual Patch (CWE-693)",
    modsecurity: (ctx) =>
      [
        `# Veydris Virtual Patch: ${ctx.safeTitle} (${ctx.cweId})`,
        `SecRule RESPONSE_HEADERS_NAMES "!@rx ^(?:Content-Security-Policy|Strict-Transport-Security|X-Frame-Options)$" \\`,
        `  "id:${ctx.ruleId},phase:3,pass,log,\\`,
        `  msg:'Veydris Audit: Missing hardened security header on ${ctx.path}',\\`,
        `  tag:'veydris/virtual-patch',tag:'${ctx.cweId}',severity:'${ctx.severity}'"`,
      ].join("\n"),
    nginx: (ctx) =>
      [
        `# Veydris Virtual Patch: ${ctx.safeTitle} (${ctx.cweId})`,
        `location ^~ ${ctx.path} {`,
        `  add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;`,
        `  add_header Content-Security-Policy "default-src 'self'; object-src 'none'; frame-ancestors 'none';" always;`,
        `  add_header X-Frame-Options "DENY" always;`,
        `  add_header X-Content-Type-Options "nosniff" always;`,
        `  add_header Referrer-Policy "strict-origin-when-cross-origin" always;`,
        `  proxy_pass http://app_upstream;`,
        `}`,
      ].join("\n"),
    cloudflare: (ctx) =>
      `# Veydris Virtual Patch (${ctx.cweId}) - Action: HTTP Response Header Modification Transform Rule\n` +
      `When: (http.request.uri.path starts_with "${ctx.path}") -> Set static headers: X-Frame-Options=DENY, X-Content-Type-Options=nosniff, Strict-Transport-Security="max-age=63072000; includeSubDomains"`,
  },
  CORS: {
    kind: "CORS",
    label: "CORS Origin Hardening Virtual Patch (CWE-942)",
    modsecurity: (ctx) =>
      [
        `# Veydris Virtual Patch: ${ctx.safeTitle} (${ctx.cweId})`,
        `SecRule REQUEST_HEADERS:Origin "!@rx ^https://${BRAND.productionHost.replaceAll(".", "\\.")}$" \\`,
        `  "id:${ctx.ruleId},phase:1,deny,status:403,log,chain,\\`,
        `  msg:'Veydris Virtual Patch: Untrusted CORS Origin blocked on ${ctx.path}',\\`,
        `  tag:'veydris/virtual-patch',tag:'${ctx.cweId}',severity:'${ctx.severity}'"`,
        `  SecRule REQUEST_HEADERS:Origin "@rx ^https?://" ""`,
      ].join("\n"),
    nginx: (ctx) =>
      [
        `# Veydris Virtual Patch: ${ctx.safeTitle} (${ctx.cweId})`,
        `location ^~ ${ctx.path} {`,
        `  if ($http_origin !~* "^https://${BRAND.productionHost.replaceAll(".", "\\.")}$") {`,
        `    return 403;`,
        `  }`,
        `  proxy_hide_header Access-Control-Allow-Origin;`,
        `  add_header Access-Control-Allow-Origin $http_origin always;`,
        `  add_header Vary "Origin" always;`,
        `  proxy_pass http://app_upstream;`,
        `}`,
      ].join("\n"),
    cloudflare: (ctx) =>
      `# Veydris Virtual Patch (${ctx.cweId}) - Action: Block\n` +
      `(http.request.uri.path starts_with "${ctx.path}" and any(http.request.headers["origin"][*] ne "") and not (any(http.request.headers["origin"][*] contains "${BRAND.productionHost}")))`,
  },
  SSRF: {
    kind: "SSRF",
    label: "SSRF Metadata & Loopback Shield (CWE-918)",
    modsecurity: (ctx) =>
      [
        `# Veydris Virtual Patch: ${ctx.safeTitle} (${ctx.cweId})`,
        `SecRule ARGS|REQUEST_BODY "@rx (?:169\\.254\\.169\\.254|127\\.0\\.0\\.1|localhost|0\\.0\\.0\\.0|::1|metadata\\.google\\.internal)" \\`,
        `  "id:${ctx.ruleId},phase:2,deny,status:403,log,t:none,t:urlDecodeUni,t:lowercase,\\`,
        `  msg:'Veydris Virtual Patch: Internal/Metadata SSRF target blocked',\\`,
        `  tag:'veydris/virtual-patch',tag:'${ctx.cweId}',severity:'${ctx.severity}'"`,
      ].join("\n"),
    nginx: (ctx) =>
      [
        `# Veydris Virtual Patch: ${ctx.safeTitle} (${ctx.cweId})`,
        `location ^~ ${ctx.path} {`,
        `  if ($request_uri ~* "(169\\.254\\.169\\.254|127\\.0\\.0\\.1|localhost|metadata\\.google\\.internal)") {`,
        `    return 403;`,
        `  }`,
        `  proxy_pass http://app_upstream;`,
        `}`,
      ].join("\n"),
    cloudflare: (ctx) =>
      `# Veydris Virtual Patch (${ctx.cweId}) - Action: Block\n` +
      `(http.request.uri.path starts_with "${ctx.path}" and (http.request.uri.query contains "169.254.169.254" or http.request.uri.query contains "127.0.0.1" or lower(http.request.uri.query) contains "localhost"))`,
  },
  BRUTE_FORCE: {
    kind: "BRUTE_FORCE",
    label: "Brute Force & Automated Scanner Throttle (CWE-307)",
    modsecurity: (ctx) =>
      [
        `# Veydris Virtual Patch: ${ctx.safeTitle} (${ctx.cweId})`,
        `SecRule REQUEST_HEADERS:User-Agent "@rx (?:sqlmap|hydra|nikto|gobuster|masscan|nuclei)" \\`,
        `  "id:${ctx.ruleId},phase:1,deny,status:429,log,t:none,t:lowercase,\\`,
        `  msg:'Veydris Virtual Patch: Automated attack scanner blocked on ${ctx.path}',\\`,
        `  tag:'veydris/virtual-patch',tag:'${ctx.cweId}',severity:'${ctx.severity}'"`,
      ].join("\n"),
    nginx: (ctx) =>
      [
        `# Veydris Virtual Patch: ${ctx.safeTitle} (${ctx.cweId})`,
        `# Define in http{}: limit_req_zone $binary_remote_addr zone=veydris_auth:10m rate=5r/s;`,
        `location ^~ ${ctx.path} {`,
        `  limit_req zone=veydris_auth burst=10 nodelay;`,
        `  limit_req_status 429;`,
        `  proxy_pass http://app_upstream;`,
        `}`,
      ].join("\n"),
    cloudflare: (ctx) =>
      `# Veydris Virtual Patch (${ctx.cweId}) - Action: Rate Limit / Block\n` +
      `(http.request.uri.path starts_with "${ctx.path}" and (lower(http.user_agent) contains "sqlmap" or lower(http.user_agent) contains "hydra" or lower(http.user_agent) contains "nuclei"))`,
  },
  GENERIC: {
    kind: "GENERIC",
    label: "Perimeter Input & Anomaly Virtual Patch",
    modsecurity: (ctx) =>
      [
        `# Veydris Virtual Patch: ${ctx.safeTitle} (${ctx.cweId})`,
        `SecRule REQUEST_URI "@beginsWith ${ctx.path}" \\`,
        `  "id:${ctx.ruleId},phase:2,deny,status:403,log,t:none,t:urlDecodeUni,t:lowercase,\\`,
        `  msg:'Veydris Virtual Patch: Suspicious payload blocked on ${ctx.path}',\\`,
        `  tag:'veydris/virtual-patch',tag:'${ctx.cweId}',severity:'${ctx.severity}',chain"`,
        `  SecRule ARGS|REQUEST_BODY "@rx (?:<\\s*script|union\\s+select|\\.\\./|\\$\\{jndi:)" \\`,
        `    "t:urlDecodeUni,t:lowercase"`,
      ].join("\n"),
    nginx: (ctx) =>
      [
        `# Veydris Virtual Patch: ${ctx.safeTitle} (${ctx.cweId})`,
        `location ^~ ${ctx.path} {`,
        `  if ($request_uri ~* "(\\.\\./|<script|union(\\s|%20)+select|\\$\\{jndi:)") {`,
        `    return 403;`,
        `  }`,
        `  proxy_pass http://app_upstream;`,
        `}`,
      ].join("\n"),
    cloudflare: (ctx) =>
      `# Veydris Virtual Patch (${ctx.cweId}) - Action: Block\n` +
      `(http.request.uri.path starts_with "${ctx.path}" and (lower(http.request.uri.query) contains "<script" or lower(http.request.uri.query) contains "union select" or http.request.uri.path contains "../"))`,
  },
};

/**
 * Generates ready-to-deploy ModSecurity, Nginx, and Cloudflare WAF virtual patches for a vulnerability.
 */
export function generateWafVirtualPatch(input: WafVulnerabilityInput): WafRuleBundle {
  const kind = classifyVulnerability(input);
  const template = RULE_TEMPLATES[kind];
  const path = extractTargetPath(input.affectedUrl);

  const ctx: RuleContext = {
    ruleId: computeDeterministicRuleId(input),
    safeTitle: sanitizeHeaderValue(input.title),
    cweId: sanitizeHeaderValue(input.cweId || "CWE-SECURITY"),
    severity: sanitizeHeaderValue((input.severity || "HIGH").toUpperCase()),
    path,
    escapedPath: escapeRegexLiteral(path),
  };

  return {
    vulnerabilityTitle: input.title,
    ruleCategory: template.label,
    ruleId: ctx.ruleId,
    cweId: ctx.cweId,
    targetPath: ctx.path,
    modsecurity: template.modsecurity(ctx),
    nginx: template.nginx(ctx),
    cloudflare: template.cloudflare(ctx),
  };
}

/**
 * Generates a consolidated virtual patch ruleset across multiple vulnerabilities.
 */
export function generateBatchWafRules(
  vulns: WafVulnerabilityInput[],
  format: Exclude<WafFormat, "all"> = "nginx"
): string {
  const header = [
    `# ============================================================================`,
    `# Veydris Autonomous Virtual Patching Ruleset (${format.toUpperCase()})`,
    `# Generated: ${new Date().toISOString()} | Findings Covered: ${vulns.length}`,
    `# ============================================================================`,
    "",
  ].join("\n");

  if (vulns.length === 0) {
    return `${header}# No open vulnerabilities matched for virtual patching.\n`;
  }

  const blocks = vulns.map((v) => {
    const bundle = generateWafVirtualPatch(v);
    return bundle[format];
  });

  return `${header}${blocks.join("\n\n")}\n`;
}
