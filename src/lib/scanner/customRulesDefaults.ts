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
