import { VulnerabilityDto } from "@/types";

export type ComplianceFramework = "SOC2" | "ISO27001" | "PCIDSS" | "HIPAA";

export interface ComplianceControl {
  id: string;
  framework: ComplianceFramework;
  code: string;
  title: string;
  description: string;
  category: string;
  status: "COMPLIANT" | "NON_COMPLIANT";
  impactSeverity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  linkedVulnerabilities: {
    id: string;
    title: string;
    severity: string;
    affectedUrl: string;
  }[];
  remediationSummary: string;
}

export interface ComplianceFrameworkResult {
  framework: ComplianceFramework;
  name: string;
  version: string;
  readinessPercentage: number;
  compliantCount: number;
  nonCompliantCount: number;
  totalControls: number;
  controls: ComplianceControl[];
}

interface ControlDefinition {
  code: string;
  title: string;
  description: string;
  category: string;
  impactSeverity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  remediationSummary: string;
  matcher: (vuln: VulnerabilityDto) => boolean;
}

const SOC2_CONTROLS: ControlDefinition[] = [
  {
    code: "CC6.1",
    title: "Logical Access Security & Identity Boundary",
    description: "System prevents unauthorized access through strong authentication and access control mechanisms.",
    category: "Access Control",
    impactSeverity: "CRITICAL",
    remediationSummary: "Enforce multi-factor authentication, sanitize tokens, and restrict unauthenticated API routes.",
    matcher: (v) =>
      v.title.toLowerCase().includes("auth") ||
      v.title.toLowerCase().includes("token") ||
      v.title.toLowerCase().includes("jwt") ||
      Boolean(v.cweId?.includes("CWE-287") || v.cweId?.includes("CWE-306")),
  },
  {
    code: "CC6.6",
    title: "Boundary Defense & Perimeter WAF Protection",
    description: "Logical boundaries are established to protect data from unauthorized external infiltration.",
    category: "Perimeter Security",
    impactSeverity: "HIGH",
    remediationSummary: "Deploy adaptive WAF rate limiting and sanitization rules to block L7 injection attacks.",
    matcher: (v) =>
      v.title.toLowerCase().includes("injection") ||
      v.title.toLowerCase().includes("rate limit") ||
      v.title.toLowerCase().includes("waf") ||
      Boolean(v.cweId?.includes("CWE-89") || v.cweId?.includes("CWE-79")),
  },
  {
    code: "CC6.8",
    title: "Malicious Code & Vulnerability Prevention",
    description: "Controls are implemented to prevent, detect, and remediate insecure software code patterns.",
    category: "Application Security",
    impactSeverity: "CRITICAL",
    remediationSummary: "Integrate SAST scanning in CI/CD and remediate high-severity code vulnerabilities prior to release.",
    matcher: (v) =>
      v.title.toLowerCase().includes("rce") ||
      v.title.toLowerCase().includes("execution") ||
      v.title.toLowerCase().includes("eval") ||
      Boolean(v.cweId?.includes("CWE-78") || v.cweId?.includes("CWE-94")),
  },
  {
    code: "CC7.1",
    title: "Vulnerability Management & Timely Remediation",
    description: "The entity identifies, assesses, and remediates security vulnerabilities on a continuous schedule.",
    category: "Risk Management",
    impactSeverity: "HIGH",
    remediationSummary: "Establish SLA-backed remediation workflows for discovered critical and high severity flaws.",
    matcher: (v) => v.status === "OPEN" && (v.severity === "CRITICAL" || v.severity === "HIGH"),
  },
  {
    code: "CC7.2",
    title: "Security Incident Monitoring & Audit Logging",
    description: "Infrastructure records audit logs and security telemetry to monitor for anomalies and intrusions.",
    category: "Monitoring",
    impactSeverity: "MEDIUM",
    remediationSummary: "Ensure structured tamper-proof audit trails for all authentication and state-mutating requests.",
    matcher: (v) =>
      v.title.toLowerCase().includes("log") ||
      v.title.toLowerCase().includes("audit") ||
      Boolean(v.cweId?.includes("CWE-778")),
  },
];

const ISO27001_CONTROLS: ControlDefinition[] = [
  {
    code: "A.8.8",
    title: "Management of Technical Vulnerabilities",
    description: "Information about technical vulnerabilities of information systems is obtained and evaluated.",
    category: "Vulnerability Management",
    impactSeverity: "CRITICAL",
    remediationSummary: "Regular automated DAST/SAST assessments and prioritized patch deployment.",
    matcher: (v) => v.status === "OPEN" && v.cvssScore >= 7.0,
  },
  {
    code: "A.8.20",
    title: "Network Security & Transport Layer Encryption",
    description: "Network controls secure data in transit across public and untrusted networks.",
    category: "Network Security",
    impactSeverity: "HIGH",
    remediationSummary: "Enforce TLS 1.3, configure HSTS headers, and disable legacy TLS/SSL cipher suites.",
    matcher: (v) =>
      v.title.toLowerCase().includes("ssl") ||
      v.title.toLowerCase().includes("tls") ||
      v.title.toLowerCase().includes("hsts") ||
      v.title.toLowerCase().includes("certificate"),
  },
  {
    code: "A.8.24",
    title: "Use of Cryptography & Key Management",
    description: "Cryptographic controls and key protection protect information confidentiality and integrity.",
    category: "Cryptography",
    impactSeverity: "HIGH",
    remediationSummary: "Replace weak hashing algorithms (MD5/SHA1) with SHA-256 and utilize secure CSPRNG.",
    matcher: (v) =>
      v.title.toLowerCase().includes("crypto") ||
      v.title.toLowerCase().includes("md5") ||
      v.title.toLowerCase().includes("random") ||
      Boolean(v.cweId?.includes("CWE-327") || v.cweId?.includes("CWE-330")),
  },
  {
    code: "A.8.28",
    title: "Secure Coding Principles & Code Hygiene",
    description: "Secure coding principles are applied to internal software development life cycles.",
    category: "Application Security",
    impactSeverity: "MEDIUM",
    remediationSummary: "Conduct pre-commit static analysis and apply input validation to all user endpoints.",
    matcher: (v) =>
      v.title.toLowerCase().includes("xss") ||
      v.title.toLowerCase().includes("csrf") ||
      v.title.toLowerCase().includes("cors") ||
      Boolean(v.cweId?.includes("CWE-79") || v.cweId?.includes("CWE-352")),
  },
];

const PCIDSS_CONTROLS: ControlDefinition[] = [
  {
    code: "Req 6.3",
    title: "Software Vulnerability Identification and Remediation",
    description: "Security vulnerabilities are identified using reputable external sources and remediated.",
    category: "Software Development",
    impactSeverity: "CRITICAL",
    remediationSummary: "Address all CVE vulnerabilities scoring CVSS 7.0+ within 30 days of discovery.",
    matcher: (v) => Boolean(v.cveId) && v.status === "OPEN" && v.cvssScore >= 7.0,
  },
  {
    code: "Req 6.4",
    title: "Public-Facing Web Applications Protected Against Attacks",
    description: "Public web applications are protected by automated technical solutions detecting and preventing web-based attacks.",
    category: "Perimeter Defense",
    impactSeverity: "HIGH",
    remediationSummary: "Deploy active WAF inspection and rate limiting on all public payment and auth endpoints.",
    matcher: (v) =>
      v.title.toLowerCase().includes("sql") ||
      v.title.toLowerCase().includes("traversal") ||
      v.title.toLowerCase().includes("ssrf") ||
      Boolean(v.cweId?.includes("CWE-89") || v.cweId?.includes("CWE-22") || v.cweId?.includes("CWE-918")),
  },
  {
    code: "Req 4.1",
    title: "Strong Cryptography For Transmission of Cardholder Data",
    description: "Strong cryptography and security protocols are implemented to safeguard data during transmission.",
    category: "Data Protection",
    impactSeverity: "CRITICAL",
    remediationSummary: "Enforce TLS 1.2+ minimum, modern cipher suites, and forward secrecy.",
    matcher: (v) =>
      v.title.toLowerCase().includes("tls") ||
      v.title.toLowerCase().includes("cleartext") ||
      v.title.toLowerCase().includes("http ") ||
      Boolean(v.cweId?.includes("CWE-319")),
  },
  {
    code: "Req 10.2",
    title: "Audit Logging for All System Components",
    description: "Audit logs record all user access to cardholder data and administrative actions.",
    category: "Audit & Logging",
    impactSeverity: "MEDIUM",
    remediationSummary: "Maintain centralized, immutable audit logging with timestamp synchronization.",
    matcher: (v) =>
      v.title.toLowerCase().includes("audit") ||
      v.title.toLowerCase().includes("logging") ||
      Boolean(v.cweId?.includes("CWE-778")),
  },
];

const HIPAA_CONTROLS: ControlDefinition[] = [
  {
    code: "164.312(a)(1)",
    title: "Access Control & Technical Identity Safeguards",
    description: "Implement technical policies to grant access only to authorized persons or software programs.",
    category: "Technical Safeguards",
    impactSeverity: "CRITICAL",
    remediationSummary: "Implement strict RBAC, automatic session timeout, and credential encryption.",
    matcher: (v) =>
      v.title.toLowerCase().includes("access control") ||
      v.title.toLowerCase().includes("idor") ||
      v.title.toLowerCase().includes("privilege") ||
      Boolean(v.cweId?.includes("CWE-639") || v.cweId?.includes("CWE-269")),
  },
  {
    code: "164.312(c)(1)",
    title: "Integrity Controls & Anti-Tampering Protections",
    description: "Implement policies to protect electronic protected health information from improper alteration.",
    category: "Technical Safeguards",
    impactSeverity: "HIGH",
    remediationSummary: "Utilize cryptographic checksums, signed JWT payloads, and strict schema validation.",
    matcher: (v) =>
      v.title.toLowerCase().includes("tamper") ||
      v.title.toLowerCase().includes("deserialization") ||
      Boolean(v.cweId?.includes("CWE-502")),
  },
  {
    code: "164.312(e)(1)",
    title: "Transmission Security & End-to-End Encryption",
    description: "Implement technical security measures to guard against unauthorized access to data transmitted over networks.",
    category: "Transmission Security",
    impactSeverity: "CRITICAL",
    remediationSummary: "Require HTTPS everywhere and configure strict HSTS with preloading.",
    matcher: (v) =>
      v.title.toLowerCase().includes("ssl") ||
      v.title.toLowerCase().includes("encryption") ||
      v.title.toLowerCase().includes("transport"),
  },
  {
    code: "164.308(a)(1)",
    title: "Security Management Process & Risk Analysis",
    description: "Conduct accurate and thorough assessments of potential risks and vulnerabilities to ePHI.",
    category: "Administrative Safeguards",
    impactSeverity: "HIGH",
    remediationSummary: "Maintain periodic continuous vulnerability scanning with formal risk scoring.",
    matcher: (v) => v.status === "OPEN" && v.cvssScore >= 8.0,
  },
];

function buildFrameworkResult(
  framework: ComplianceFramework,
  name: string,
  version: string,
  definitions: ControlDefinition[],
  vulnerabilities: VulnerabilityDto[]
): ComplianceFrameworkResult {
  const controls: ComplianceControl[] = definitions.map((def, idx) => {
    const matchedVulns = vulnerabilities.filter(def.matcher);
    const hasOpenViolation = matchedVulns.some((v) => v.status === "OPEN");
    const status: "COMPLIANT" | "NON_COMPLIANT" = hasOpenViolation ? "NON_COMPLIANT" : "COMPLIANT";

    return {
      id: `${framework.toLowerCase()}_ctrl_${idx + 1}`,
      framework,
      code: def.code,
      title: def.title,
      description: def.description,
      category: def.category,
      status,
      impactSeverity: def.impactSeverity,
      linkedVulnerabilities: matchedVulns.map((v) => ({
        id: v.id,
        title: v.title,
        severity: v.severity,
        affectedUrl: v.affectedUrl,
      })),
      remediationSummary: def.remediationSummary,
    };
  });

  const totalControls = controls.length;
  const compliantCount = controls.filter((c) => c.status === "COMPLIANT").length;
  const nonCompliantCount = totalControls - compliantCount;
  const readinessPercentage = Math.round((compliantCount / Math.max(1, totalControls)) * 100);

  return {
    framework,
    name,
    version,
    readinessPercentage,
    compliantCount,
    nonCompliantCount,
    totalControls,
    controls,
  };
}

export function evaluateCompliance(
  vulnerabilities: VulnerabilityDto[]
): Record<ComplianceFramework, ComplianceFrameworkResult> {
  return {
    SOC2: buildFrameworkResult(
      "SOC2",
      "SOC 2 Type II",
      "2022 Trust Services Criteria",
      SOC2_CONTROLS,
      vulnerabilities
    ),
    ISO27001: buildFrameworkResult(
      "ISO27001",
      "ISO/IEC 27001",
      "2022 Information Security Standard",
      ISO27001_CONTROLS,
      vulnerabilities
    ),
    PCIDSS: buildFrameworkResult(
      "PCIDSS",
      "PCI-DSS",
      "Version 4.0 Standard",
      PCIDSS_CONTROLS,
      vulnerabilities
    ),
    HIPAA: buildFrameworkResult(
      "HIPAA",
      "HIPAA Security Rule",
      "45 CFR Part 164 Subpart C",
      HIPAA_CONTROLS,
      vulnerabilities
    ),
  };
}
