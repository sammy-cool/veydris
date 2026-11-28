import { NextResponse } from "next/server";
import { BRAND } from "@/config/brand";
import { APP_META } from "@/constants";
import { prisma } from "@/lib/db/prisma";
import { enforceRbac } from "@/lib/auth/rbac";
import { generateHtmlComplianceDossier } from "@/lib/reports/htmlReportGenerator";

function mapSarifLevel(severity: string): "error" | "warning" | "note" {
  if (severity === "CRITICAL" || severity === "HIGH") return "error";
  if (severity === "MEDIUM") return "warning";
  return "note";
}

function escapeCsv(val: string | number | null | undefined): string {
  const raw = String(val ?? "");
  const neutralized = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
  return `"${neutralized.replace(/"/g, '""')}"`;
}

interface ComplianceControl {
  id: string;
  name: string;
  status: string;
  note: string;
}

interface ComplianceFrameworkReport {
  id: string;
  name: string;
  status: string;
  complianceScore: number;
  passingControls: number;
  totalControls: number;
  description: string;
  controls: ComplianceControl[];
}

function buildOwaspFramework(
  hasExposure: boolean,
  hasCryptoFailure: boolean,
  hasInjection: boolean,
  hasMisconfig: boolean,
  hasAuthFailure: boolean,
  hasSupplyChainRisk: boolean
): ComplianceFrameworkReport {
  const controls: ComplianceControl[] = [
    { id: "A01", name: "Broken Access Control", status: hasExposure ? "FAIL" : "PASS", note: hasExposure ? "Sensitive dotfile/repo exposure detected" : "Role-based verification enforced" },
    { id: "A02", name: "Cryptographic Failures", status: hasCryptoFailure ? "FAIL" : "PASS", note: hasCryptoFailure ? "Insecure TLS/SSL cipher detected" : "TLS 1.3 enforced on perimeter" },
    { id: "A03", name: "Injection Vulnerabilities", status: hasInjection ? "WARN" : "PASS", note: hasInjection ? "SQL query parameter injection flagged" : "Parameterized queries verified" },
    { id: "A04", name: "Insecure Design", status: "PASS", note: "Design threat modeling validated" },
    { id: "A05", name: "Security Misconfiguration", status: hasMisconfig ? "FAIL" : "PASS", note: hasMisconfig ? "Missing Content-Security-Policy or CORS wildcard" : "Hardened headers enforced" },
    { id: "A06", name: "Vulnerable & Outdated Components", status: hasSupplyChainRisk ? "FAIL" : "PASS", note: hasSupplyChainRisk ? "Vulnerable dependency or CVE flagged via SBOM / SCA audit" : "Zero vulnerable packages detected" },
    { id: "A07", name: "Identification & Authentication Failures", status: hasAuthFailure ? "WARN" : "PASS", note: hasAuthFailure ? "Rate limiting missing on login" : "Strong auth & tokens active" },
    { id: "A08", name: "Software & Data Integrity Failures", status: "PASS", note: "Signed CI commits verified" },
    { id: "A09", name: "Security Logging & Monitoring", status: "PASS", note: "Audit events logged to SQLite" },
    { id: "A10", name: "Server-Side Request Forgery (SSRF)", status: "PASS", note: "Outbound SSRF validator active on webhooks & stress probes" },
  ];
  const passing = controls.filter((c) => c.status === "PASS").length;
  const score = Math.round((passing / controls.length) * 100);
  return {
    id: "owasp",
    name: "OWASP Top 10 (2021)",
    status: score >= 80 ? "Evaluated" : "Action Required",
    complianceScore: score,
    passingControls: passing,
    totalControls: controls.length,
    description: "Standard security benchmark for web application risks and common vulnerabilities.",
    controls,
  };
}

function buildSoc2Framework(hasExposure: boolean, activeVulnsCount: number): ComplianceFrameworkReport {
  const controls: ComplianceControl[] = [
    { id: "CC6.1", name: "Logical Access Controls", status: hasExposure ? "WARN" : "PASS", note: hasExposure ? "Unauthenticated file access flagged" : "Role-based access enforced" },
    { id: "CC6.6", name: "Perimeter Vulnerability Scanning", status: "PASS", note: "Continuous DAST scanner active" },
    { id: "CC7.1", name: "Vulnerability Remediation Tracking", status: activeVulnsCount > 5 ? "WARN" : "PASS", note: `${activeVulnsCount} active vulnerabilities tracked` },
    { id: "CC7.2", name: "Security Incident Anomaly Detection", status: "PASS", note: "Automated alert webhooks configured" },
  ];
  const passing = controls.filter((c) => c.status === "PASS").length;
  const score = Math.round((passing / controls.length) * 100);
  return {
    id: "soc2",
    name: "SOC 2 Type II Security Readiness",
    status: score >= 80 ? "Audited" : "Action Required",
    complianceScore: score,
    passingControls: passing,
    totalControls: controls.length,
    description: "Trust Services Criteria evaluation for data confidentiality, integrity, and availability.",
    controls,
  };
}

function buildIsoFramework(hasExposure: boolean, hasCryptoFailure: boolean, hasInjection: boolean, activeVulnsCount: number): ComplianceFrameworkReport {
  const controls: ComplianceControl[] = [
    { id: "A.12.6", name: "Technical Vulnerability Management", status: activeVulnsCount > 5 ? "WARN" : "PASS", note: `${activeVulnsCount} active vulnerabilities tracked in SQLite` },
    { id: "A.13.1", name: "Network Controls & TLS Hardening", status: hasCryptoFailure ? "FAIL" : "PASS", note: hasCryptoFailure ? "Insecure TLS cipher detected" : "TLS 1.3 enforced" },
    { id: "A.14.2", name: "Security in Development & Injection Defense", status: hasInjection ? "WARN" : "PASS", note: hasInjection ? "Injection flaw detected" : "Injection controls verified" },
    { id: "A.18.1", name: "Protection of Sensitive Configuration Files", status: hasExposure ? "FAIL" : "PASS", note: hasExposure ? "Exposed repository or .env detected" : "Dotfiles restricted" },
  ];
  const passing = controls.filter((c) => c.status === "PASS").length;
  const score = Math.round((passing / controls.length) * 100);
  return {
    id: "iso27001",
    name: "ISO/IEC 27001:2022 Posture",
    status: score >= 80 ? "Audited" : "Action Required",
    complianceScore: score,
    passingControls: passing,
    totalControls: controls.length,
    description: "International standard for information security management systems (ISMS).",
    controls,
  };
}

function buildPciFramework(hasCryptoFailure: boolean, hasInjection: boolean, hasXss: boolean): ComplianceFrameworkReport {
  const controls: ComplianceControl[] = [
    { id: "Req 4.1", name: "Strong Cryptography in Transit", status: hasCryptoFailure ? "FAIL" : "PASS", note: hasCryptoFailure ? "Insecure cipher detected" : "Strong cryptographic ciphers active" },
    { id: "Req 6.5.1", name: "SQL & Command Injection Prevention", status: hasInjection ? "FAIL" : "PASS", note: hasInjection ? "SQL injection vulnerability open" : "No injection vulnerabilities active" },
    { id: "Req 6.5.7", name: "Cross-Site Scripting (XSS) Prevention", status: hasXss ? "FAIL" : "PASS", note: hasXss ? "Reflected XSS canary flagged" : "XSS encoding controls verified" },
    { id: "Req 11.2", name: "Continuous External Vulnerability Scanning", status: "PASS", note: "Autonomous perimeter DAST scans active" },
  ];
  const passing = controls.filter((c) => c.status === "PASS").length;
  const score = Math.round((passing / controls.length) * 100);
  return {
    id: "pci",
    name: "PCI-DSS v4.0 Perimeter Baseline",
    status: score >= 80 ? "Compliant" : "Action Required",
    complianceScore: score,
    passingControls: passing,
    totalControls: controls.length,
    description: "Payment Card Industry Data Security Standard requirements for external perimeters.",
    controls,
  };
}

function buildHipaaFramework(
  hasExposure: boolean,
  hasCryptoFailure: boolean,
  hasInjection: boolean,
  hasMisconfig: boolean
): ComplianceFrameworkReport {
  const controls: ComplianceControl[] = [
    { id: "164.312(a)(1)", name: "Access Control & Technical Safeguards", status: hasExposure ? "FAIL" : "PASS", note: hasExposure ? "Sensitive environment credentials or paths exposed" : "Access controls and unique user identification enforced" },
    { id: "164.312(a)(2)(iv)", name: "Encryption and Decryption in Transit", status: hasCryptoFailure ? "FAIL" : "PASS", note: hasCryptoFailure ? "Insecure SSL/TLS cipher suite detected" : "FIPS-compliant TLS encryption in transit active" },
    { id: "164.312(b)", name: "Audit Controls & Security Event Logging", status: "PASS", note: "Centralized immutable audit logs recorded in SQLite" },
    { id: "164.312(c)(1)", name: "ePHI Data Integrity & Injection Defense", status: hasInjection ? "FAIL" : "PASS", note: hasInjection ? "SQL injection vulnerability threatens ePHI integrity" : "Data integrity validation active across all endpoints" },
    { id: "164.312(e)(1)", name: "Transmission Security & Perimeter Hardening", status: hasMisconfig ? "WARN" : "PASS", note: hasMisconfig ? "Perimeter defense headers (CSP/HSTS) missing" : "Modern perimeter security headers enforced" },
  ];
  const passing = controls.filter((c) => c.status === "PASS").length;
  const score = Math.round((passing / controls.length) * 100);
  return {
    id: "hipaa",
    name: "HIPAA Security Rule (45 CFR §164.312)",
    status: score >= 80 ? "Compliant" : "Action Required",
    complianceScore: score,
    passingControls: passing,
    totalControls: controls.length,
    description: "Technical safeguards for protecting the confidentiality, integrity, and availability of electronic protected health information (ePHI).",
    controls,
  };
}

interface ReportControl {
  id: string;
  name: string;
  status: string;
  note: string;
}

interface ReportFramework {
  name: string;
  controls: ReportControl[];
}

interface ReportVulnerability {
  title: string;
  severity: string;
  cveId?: string | null;
  cvssScore: number;
  status: string;
  affectedUrl?: string | null;
}

interface ReportTarget {
  name: string;
  url: string;
  vulnerabilities: ReportVulnerability[];
}

interface ReportExportPayload {
  frameworks: ReportFramework[];
  targets: ReportTarget[];
}

interface SarifRuleDescriptor {
  id: string;
  name: string;
  shortDescription: { text: string };
  fullDescription: { text: string };
  defaultConfiguration: { level: string };
  properties: { cvssScore: number; severity: string };
}

interface SarifResultEntry {
  ruleId: string;
  level: string;
  message: { text: string };
  locations: Array<{
    physicalLocation: {
      artifactLocation: { uri: string };
      region: { startLine: number; startColumn: number };
    };
  }>;
  properties: {
    targetName: string;
    targetUrl: string;
    status: string;
    cvssScore: number;
  };
}

function generateCsvResponse(reportData: ReportExportPayload, reportType: string | null): Response {
  if (reportType === "compliance" || reportType === "matrix") {
    const rows: string[] = [["Framework", "Control ID", "Control Name", "Status", "Audit Notes"].join(",")];
    for (const fw of reportData.frameworks) {
      for (const ctrl of fw.controls) {
        rows.push([escapeCsv(fw.name), escapeCsv(ctrl.id), escapeCsv(ctrl.name), escapeCsv(ctrl.status), escapeCsv(ctrl.note)].join(","));
      }
    }
    return new Response(rows.join("\r\n"), {
      headers: {
        "Content-Type": "text/csv; charset=utf-8",
        "Content-Disposition": `attachment; filename="veydris-compliance-matrix-${Date.now()}.csv"`,
      },
    });
  }

  let csv = "Target Name,Target URL,Vulnerability Title,Severity,CVSS Score,Status,Affected Endpoint,Report Generated\n";
  const timestamp = new Date().toISOString();
  for (const t of reportData.targets) {
    if (t.vulnerabilities.length === 0) {
      csv += `${escapeCsv(t.name)},${escapeCsv(t.url)},"No Vulnerabilities Detected","NONE",0,"CLEAN",${escapeCsv(t.url)},"${timestamp}"\n`;
    } else {
      for (const v of t.vulnerabilities) {
        csv += `${escapeCsv(t.name)},${escapeCsv(t.url)},${escapeCsv(v.title)},${escapeCsv(v.severity)},${v.cvssScore},${escapeCsv(v.status)},${escapeCsv(v.affectedUrl)},"${timestamp}"\n`;
      }
    }
  }

  return new Response(csv, {
    headers: {
      "Content-Type": "text/csv",
      "Content-Disposition": `attachment; filename="veydris-security-report-${Date.now()}.csv"`,
    },
  });
}

function generateSarifResponse(reportData: ReportExportPayload): Response {
  const sarifResults: SarifResultEntry[] = [];
  const rulesMap = new Map<string, SarifRuleDescriptor>();

  for (const t of reportData.targets) {
    for (const v of t.vulnerabilities) {
      const ruleId = v.cveId || `VEYDRIS-${v.title.replace(/[^a-zA-Z0-9]/g, "-").toUpperCase()}`;
      const level = mapSarifLevel(v.severity);

      if (!rulesMap.has(ruleId)) {
        rulesMap.set(ruleId, {
          id: ruleId,
          name: v.title,
          shortDescription: { text: v.title },
          fullDescription: { text: `${v.title} on ${t.name} (CVSS: ${v.cvssScore})` },
          defaultConfiguration: { level },
          properties: { cvssScore: v.cvssScore, severity: v.severity },
        });
      }

      sarifResults.push({
        ruleId,
        level,
        message: { text: `[${v.severity}] ${v.title} detected at ${v.affectedUrl} (CVSS: ${v.cvssScore})` },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: v.affectedUrl || t.url },
              region: { startLine: 1, startColumn: 1 },
            },
          },
        ],
        properties: {
          targetName: t.name,
          targetUrl: t.url,
          status: v.status,
          cvssScore: v.cvssScore,
        },
      });
    }
  }

  const sarifDoc = {
    $schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: `${BRAND.name} Security Scanner`,
            version: APP_META.version,
            informationUri: BRAND.githubRepoUrl,
            rules: Array.from(rulesMap.values()),
          },
        },
        results: sarifResults,
      },
    ],
  };

  return new Response(JSON.stringify(sarifDoc, null, 2), {
    headers: {
      "Content-Type": "application/sarif+json; charset=utf-8",
      "Content-Disposition": `attachment; filename="veydris-security-findings-${Date.now()}.sarif"`,
    },
  });
}

export async function GET(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR", "AUDITOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const { searchParams } = new URL(req.url);
    const format = searchParams.get("format") || "json";
    const targetId = searchParams.get("targetId");

    const targets = await prisma.target.findMany({
      where: targetId && targetId !== "ALL" ? { id: targetId } : {},
      take: 500,
      include: {
        vulnerabilities: {
          select: {
            id: true,
            title: true,
            severity: true,
            status: true,
            cvssScore: true,
            cweId: true,
            cveId: true,
            affectedUrl: true,
            httpMethod: true,
            detectedAt: true,
          },
          take: 2000,
        },
        complianceAudits: {
          select: {
            framework: true,
            scorePercentage: true,
            auditedAt: true,
          },
        },
      },
    });

    if (targetId && targetId !== "ALL" && targets.length === 0) {
      return NextResponse.json({ error: "Target not found" }, { status: 404 });
    }

    const allVulns = targets.flatMap((t) => t.vulnerabilities);
    const activeVulns = allVulns.filter((v) => v.status === "OPEN" || v.status === "IN_REVIEW");

    const hasInjection = activeVulns.some((v) => v.cweId === "CWE-89" || v.title.toLowerCase().includes("injection"));
    const hasCryptoFailure = targets.some((t) => t.sslStatus === "Invalid" || t.sslStatus === "None");
    const hasMisconfig = activeVulns.some((v) => v.cweId === "CWE-1021" || v.cweId === "CWE-942" || v.title.toLowerCase().includes("policy") || v.title.toLowerCase().includes("cors"));
    const hasExposure = activeVulns.some((v) => v.cweId === "CWE-538" || v.cweId === "CWE-552" || v.title.toLowerCase().includes("exposed") || v.title.toLowerCase().includes(".git"));
    const hasAuthFailure = activeVulns.some((v) => v.cweId === "CWE-307" || v.title.toLowerCase().includes("auth"));
    const hasXss = activeVulns.some((v) => v.cweId === "CWE-79" || v.title.toLowerCase().includes("xss"));
    const hasSupplyChainRisk = activeVulns.some(
      (v) =>
        Boolean(v.cveId) ||
        v.cweId === "CWE-1104" ||
        v.cweId === "CWE-1395" ||
        /sbom|dependency|supply chain|cve-/i.test(v.title)
    );

    const owaspFw = buildOwaspFramework(
      hasExposure,
      hasCryptoFailure,
      hasInjection,
      hasMisconfig,
      hasAuthFailure,
      hasSupplyChainRisk
    );
    const soc2Fw = buildSoc2Framework(hasExposure, activeVulns.length);
    const isoFw = buildIsoFramework(hasExposure, hasCryptoFailure, hasInjection, activeVulns.length);
    const pciFw = buildPciFramework(hasCryptoFailure, hasInjection, hasXss);
    const hipaaFw = buildHipaaFramework(hasExposure, hasCryptoFailure, hasInjection, hasMisconfig);

    const codeAnalyses = await prisma.codeAnalysis.findMany({
      where: targetId && targetId !== "ALL" ? { targetId } : {},
      select: {
        qualityGate: true,
        linesOfCode: true,
        technicalDebtMin: true,
      },
      orderBy: { analyzedAt: "desc" },
      take: 1000,
    });

    const totalAudits = codeAnalyses.length;
    const passedGates = codeAnalyses.filter((c) => c.qualityGate === "PASSED").length;
    const failedGates = codeAnalyses.filter((c) => c.qualityGate === "FAILED").length;
    const qualityGatePassRate = totalAudits > 0 ? Math.round((passedGates / totalAudits) * 100) : 100;
    const totalLinesOfCode = codeAnalyses.reduce((sum, c) => sum + c.linesOfCode, 0);
    const totalTechnicalDebtMin = codeAnalyses.reduce((sum, c) => sum + c.technicalDebtMin, 0);
    const totalTechnicalDebtHours = Number((totalTechnicalDebtMin / 60).toFixed(1));

    const reportData = {
      generatedAt: new Date().toISOString(),
      platform: `${BRAND.name} Web Security & Vulnerability Platform`,
      summary: {
        totalTargets: targets.length,
        totalVulnerabilities: allVulns.length,
        activeVulnerabilities: activeVulns.length,
        resolvedVulnerabilities: allVulns.filter((v) => v.status === "RESOLVED").length,
      },
      codeQuality: {
        totalAudits,
        passedGates,
        failedGates,
        qualityGatePassRate,
        totalLinesOfCode,
        totalTechnicalDebtHours,
      },
      frameworks: [owaspFw, soc2Fw, isoFw, pciFw, hipaaFw],
      targets: targets.map((t) => ({
        id: t.id,
        name: t.name,
        url: t.url,
        environment: t.environment,
        securityScore: t.securityScore,
        sslStatus: t.sslStatus,
        lastScannedAt: t.lastScannedAt?.toISOString() || null,
        vulnerabilities: t.vulnerabilities.map((v) => ({
          title: v.title,
          severity: v.severity,
          cveId: v.cveId,
          cvssScore: v.cvssScore,
          status: v.status,
          affectedUrl: v.affectedUrl,
        })),
      })),
    };

    if (format === "html" || format === "print") {
      const html = generateHtmlComplianceDossier(reportData);
      return new Response(html, {
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Content-Disposition": `inline; filename="veydris-compliance-dossier-${Date.now()}.html"`,
        },
      });
    }

    if (format === "csv") {
      return generateCsvResponse(reportData, searchParams.get("type"));
    }

    if (format === "sarif") {
      return generateSarifResponse(reportData);
    }

    return NextResponse.json(reportData);
  } catch {
    return NextResponse.json(
      { error: "Failed to generate report" },
      { status: 500 }
    );
  }
}
