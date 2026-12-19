/**
 * Centralized Single Source of Truth for Security, DevSecOps & Platform Claim Explainers.
 * Powers interactive (i) InfoTooltip guides across landing, dashboard, and module pages
 * so developers, security teams, and non-specialists immediately understand every claim.
 */
export interface GlossaryEntry {
  term: string;
  shortDesc: string;
  whyItMatters: string;
}

export const SECURITY_GLOSSARY = {
  devsecops: {
    term: "DevSecOps",
    shortDesc: "Integrates automated security testing directly into development and CI/CD delivery pipelines.",
    whyItMatters: "Catches vulnerabilities before code reaches production instead of auditing manually months later.",
  },
  dast: {
    term: "DAST (Dynamic Application Security Testing)",
    shortDesc: "Black-box security testing that probes your live HTTP/HTTPS app or API from the outside like an attacker.",
    whyItMatters: "Detects missing security headers, exposed .env/.git files, CORS leaks, TLS flaws, SQLi, and XSS at runtime.",
  },
  sast: {
    term: "SAST (Static Application Security Testing)",
    shortDesc: "Uses the TypeScript compiler AST for JavaScript and TypeScript, alongside pattern checks for supported file types, without executing the submitted code.",
    whyItMatters: "Flags suspicious code and secrets for review. Rule matches do not prove exploitability or cover every vulnerability.",
  },
  sbom: {
    term: "CycloneDX SBOM & CISA KEV",
    shortDesc: "Builds a CycloneDX v1.5 inventory from supported npm, Python, and Go manifests and checks available advisory data.",
    whyItMatters: "Helps prioritize dependency updates. Results depend on the supplied dependency versions and the advisory data available to the scan.",
  },
  asm: {
    term: "Attack Surface Management (ASM)",
    shortDesc: "Tracks configured targets, discovered endpoints, and their recorded security findings.",
    whyItMatters: "Helps teams review the assets they monitor. An inventory is limited by the targets and discovery checks that have run.",
  },
  nextjs: {
    term: "Next.js 15 App Router Stack",
    shortDesc: "Modern React 19 + Next.js 15 server/edge architecture paired with strict CSP, HSTS, and Prisma/Turso persistence.",
    whyItMatters: "Provides the application and API runtime. Deployment performance and operating costs depend on your infrastructure.",
  },
  cvss: {
    term: "FIRST CVSS v3.1 Scoring",
    shortDesc: "Industry-standard Common Vulnerability Scoring System (0.0–10.0) calculating impact and exploitability severity.",
    whyItMatters: "Ranks Critical, High, Medium, Low, and Info findings consistently for developer and compliance triage.",
  },
  oast: {
    term: "OAST (Out-of-Band SSRF Canary)",
    shortDesc: "Injects unique correlation callback tokens into parameters to verify blind Server-Side Request Forgery safely.",
    whyItMatters: "Correlates a callback with a scan token. Review the callback evidence and target context before confirming a vulnerability.",
  },
  bas: {
    term: "BAS & Traffic Stress Simulation",
    shortDesc: "Breach & Attack Simulation replays SQLi, XSS, brute-force, and L7 traffic bursts to verify WAF & rate-limit defenses.",
    whyItMatters: "Measures responses to the configured test traffic. Status codes and simulated traffic alone cannot establish that an attack was prevented.",
  },
  waf: {
    term: "Virtual Patching (WAF Rules)",
    shortDesc: "Generates suggested Nginx, ModSecurity, and Cloudflare WAF rules from detected findings.",
    whyItMatters: "Provides a starting point for mitigation. Review and test each rule against your application before deployment.",
  },
  compliance: {
    term: "Multi-Framework Compliance & SARIF",
    shortDesc: "Maps stored finding records to selected review topics (legacy OWASP 2021 and PCI DSS v4.0, SOC 2, ISO 27001 and HIPAA).",
    whyItMatters: "Exports JSON, CSV, printable HTML, and SARIF for review. Finding mappings do not establish regulatory compliance or certification.",
  },
  defcon: {
    term: "SOC DEFCON Posture Tier",
    shortDesc: "Real-time fleet threat level from DEF-5 (Hardened) down to DEF-1 (Critical Emergency) derived from open findings.",
    whyItMatters: "Summarizes urgency at a glance across all monitored targets or a specific selected asset.",
  },
  zeroCc: {
    term: "Open Source & Self-Hosting",
    shortDesc: "Veydris is MIT-licensed software that can run with local SQLite or configured remote libSQL storage.",
    whyItMatters: "You choose the deployment. Hosting, storage, and optional services have their own costs, limits, and availability.",
  },
} as const satisfies Record<string, GlossaryEntry>;

export type SecurityGlossaryKey = keyof typeof SECURITY_GLOSSARY;
