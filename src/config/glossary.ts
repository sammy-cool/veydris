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
    shortDesc: "Analyzes TypeScript, JavaScript, Python, Go, Java, Bash, and Dockerfiles via real Compiler AST without executing code.",
    whyItMatters: "Pinpoints exact vulnerable lines, hardcoded secrets (CWE-798), cognitive complexity, and insecure patterns.",
  },
  sbom: {
    term: "CycloneDX SBOM & CISA KEV",
    shortDesc: "Generates a complete Software Bill of Materials (v1.5) for npm, PyPI, and Go dependencies and flags known CVEs.",
    whyItMatters: "Highlights actively exploited vulnerabilities listed in CISA KEV so you patch dangerous third-party packages fast.",
  },
  asm: {
    term: "Attack Surface Management (ASM)",
    shortDesc: "Continuously discovers exposed domains, subdomains, open web ingress endpoints, and attack-path blast radiuses.",
    whyItMatters: "Gives teams live visibility into every public entry point attackers can probe.",
  },
  nextjs: {
    term: "Next.js 15 App Router Stack",
    shortDesc: "Modern React 19 + Next.js 15 server/edge architecture paired with strict CSP, HSTS, and Prisma/Turso persistence.",
    whyItMatters: "Delivers fast SSR/API performance, strong header hardening, and zero-cost open-source deployability.",
  },
  cvss: {
    term: "FIRST CVSS v3.1 Scoring",
    shortDesc: "Industry-standard Common Vulnerability Scoring System (0.0–10.0) calculating impact and exploitability severity.",
    whyItMatters: "Ranks Critical, High, Medium, Low, and Info findings consistently for developer and compliance triage.",
  },
  oast: {
    term: "OAST (Out-of-Band SSRF Canary)",
    shortDesc: "Injects unique correlation callback tokens into parameters to verify blind Server-Side Request Forgery safely.",
    whyItMatters: "Confirms hidden internal network callbacks with near-zero false positives without paid third-party OAST servers.",
  },
  bas: {
    term: "BAS & Traffic Stress Simulation",
    shortDesc: "Breach & Attack Simulation replays SQLi, XSS, brute-force, and L7 traffic bursts to verify WAF & rate-limit defenses.",
    whyItMatters: "Proves whether your perimeter blocks real attacks and tracks SRE Error Budget burn rates.",
  },
  waf: {
    term: "Virtual Patching (WAF Rules)",
    shortDesc: "Auto-generates ready-to-deploy Nginx, ModSecurity OWASP CRS, and Cloudflare WAF rules from detected findings.",
    whyItMatters: "Shields live endpoints in seconds while engineering teams deploy permanent code fixes.",
  },
  compliance: {
    term: "Multi-Framework Compliance & SARIF",
    shortDesc: "Maps active vulnerabilities and controls to OWASP Top 10, SOC 2, ISO 27001, PCI-DSS v4.0, and HIPAA.",
    whyItMatters: "Exports audit-ready JSON, CSV, printable HTML dossiers, and OASIS SARIF v2.1.0 for GitHub Code Scanning.",
  },
  defcon: {
    term: "SOC DEFCON Posture Tier",
    shortDesc: "Real-time fleet threat level from DEF-5 (Hardened) down to DEF-1 (Critical Emergency) derived from open findings.",
    whyItMatters: "Summarizes urgency at a glance across all monitored targets or a specific selected asset.",
  },
  zeroCc: {
    term: "100% Free & Zero Credit Card",
    shortDesc: "Built completely with MIT/Apache-2.0 open-source tools, local SQLite WAL, or Turso libSQL Free Tier.",
    whyItMatters: "Run on your laptop, Docker container, or free Render cloud pod with zero usage meters or billing lock-in.",
  },
} as const satisfies Record<string, GlossaryEntry>;

export type SecurityGlossaryKey = keyof typeof SECURITY_GLOSSARY;
