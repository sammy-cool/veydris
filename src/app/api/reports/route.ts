import { NextResponse } from "next/server";
import { BRAND } from "@/config/brand";
import { APP_META } from "@/constants";
import { listCodeAnalysesSummary } from "@/lib/repositories/codeAnalysisRepository";
import { loadReportExportTargets } from "@/lib/repositories/systemRepository";
import { enforceRbac } from "@/lib/auth/rbac";
import { escapeCsvCell } from "@/lib/api/apiResponse";
import { generateHtmlComplianceDossier } from "@/lib/reports/htmlReportGenerator";
import { evaluateCompliance, type ComplianceFinding } from "@/lib/compliance/complianceEngine";
import { buildOwaspFramework, toReportFramework } from "@/lib/compliance/reportReview";
import { REPORT_LIMITS, REPORT_SCOPE_HEADER, reportScopeHeader, reportWindow, reportGateRate, reportTruncationLabel, type ReportScope, type ReportTruncation } from "@/lib/reports/reportScope";

function mapSarifLevel(severity: string): "error" | "warning" | "note" {
  if (severity === "CRITICAL" || severity === "HIGH") return "error";
  if (severity === "MEDIUM") return "warning";
  return "note";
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
  truncation: ReportTruncation;
  scope: ReportScope;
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
    const rows: string[] = [["Framework", "Control ID", "Control Name", "Status", "Review Notes", "Evidence Basis", "Record Limit Status"].join(",")];
    for (const fw of reportData.frameworks) {
      for (const ctrl of fw.controls) {
        rows.push([escapeCsvCell(fw.name), escapeCsvCell(ctrl.id), escapeCsvCell(ctrl.name), escapeCsvCell(ctrl.status), escapeCsvCell(ctrl.note), "UNVERIFIED_RECORDED_FINDINGS", escapeCsvCell(reportTruncationLabel(reportData.truncation))].join(","));
      }
    }
    return new Response(rows.join("\r\n"), {
      headers: {
        "Content-Type": "text/csv; charset=utf-8",
        "Content-Disposition": `attachment; filename="veydris-compliance-matrix-${Date.now()}.csv"`,
        "X-Content-Type-Options": "nosniff",
      },
    });
  }

  let csv = "Target Name,Target URL,Vulnerability Title,Severity,CVSS Score,Status,Affected Endpoint,Report Generated,Evidence Basis,Record Limit Status\n";
  const timestamp = new Date().toISOString();
  const limitStatus = escapeCsvCell(reportTruncationLabel(reportData.truncation));
  for (const t of reportData.targets) {
    if (t.vulnerabilities.length === 0) {
      csv += `${escapeCsvCell(t.name)},${escapeCsvCell(t.url)},"No finding records returned for target","NONE",,"NOT_ASSESSED",${escapeCsvCell(t.url)},"${timestamp}",UNVERIFIED_RECORDED_FINDINGS,${limitStatus}\n`;
    } else {
      for (const v of t.vulnerabilities) {
        csv += `${escapeCsvCell(t.name)},${escapeCsvCell(t.url)},${escapeCsvCell(v.title)},${escapeCsvCell(v.severity)},${v.cvssScore},${escapeCsvCell(v.status)},${escapeCsvCell(v.affectedUrl)},"${timestamp}",UNVERIFIED_RECORDED_FINDINGS,${limitStatus}\n`;
      }
    }
  }

  return new Response(csv, {
    headers: {
      "Content-Type": "text/csv",
      "Content-Disposition": `attachment; filename="veydris-security-report-${Date.now()}.csv"`,
      "X-Content-Type-Options": "nosniff",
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
        message: { text: `[${v.severity}] ${v.title} recorded at ${v.affectedUrl} (CVSS: ${v.cvssScore})` },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: v.affectedUrl || t.url },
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
            name: `${BRAND.name} Finding Record Export`,
            version: APP_META.version,
            informationUri: BRAND.githubRepoUrl,
            rules: Array.from(rulesMap.values()),
          },
        },
        properties: { evidenceBasis: "UNVERIFIED_RECORDED_FINDINGS", scope: reportData.scope, truncation: reportData.truncation, exportLimits: REPORT_LIMITS },
        results: sarifResults,
      },
    ],
  };

  return new Response(JSON.stringify(sarifDoc, null, 2), {
    headers: {
      "Content-Type": "application/sarif+json; charset=utf-8",
      "Content-Disposition": `attachment; filename="veydris-security-findings-${Date.now()}.sarif"`,
      "X-Content-Type-Options": "nosniff",
    },
  });
}

function reportResponse(response: Response, scope: ReportScope) {
  response.headers.set("Cache-Control", "private, no-store");
  response.headers.set(REPORT_SCOPE_HEADER, reportScopeHeader(scope));
  return response;
}

export async function GET(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR", "AUDITOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const { searchParams } = new URL(req.url);
    const format = (searchParams.get("format") || "json").toLowerCase();
    const VALID_REPORT_FORMATS = new Set(["json", "csv", "html", "print", "sarif"]);
    if (!VALID_REPORT_FORMATS.has(format)) {
      return NextResponse.json(
        { error: "Invalid format. Supported formats: json, csv, html, print, sarif" },
        { status: 400 }
      );
    }
    const requestedTarget = searchParams.get("targetId");
    const targetId = requestedTarget && requestedTarget !== "ALL" ? requestedTarget : null;
    const scope = { workspaceId: rbac.auth.workspaceId, targetId };
    const { targets, truncation } = await loadReportExportTargets(targetId, scope.workspaceId);

    if (targetId && targets.length === 0) {
      return NextResponse.json({ error: "Target not found" }, { status: 404 });
    }

    const allVulns = targets.flatMap((t) => t.vulnerabilities);
    const activeVulns = allVulns.filter((v) => v.status === "OPEN" || v.status === "IN_REVIEW");

    const hasInjection = activeVulns.some((v) => v.cweId === "CWE-89" || v.title.toLowerCase().includes("injection"));
    const hasCryptoFailure = targets.some((t) => t.sslStatus === "Invalid" || t.sslStatus === "None");
    const hasMisconfig = activeVulns.some((v) => v.cweId === "CWE-1021" || v.cweId === "CWE-942" || v.title.toLowerCase().includes("policy") || v.title.toLowerCase().includes("cors"));
    const hasExposure = activeVulns.some((v) => v.cweId === "CWE-538" || v.cweId === "CWE-552" || v.title.toLowerCase().includes("exposed") || v.title.toLowerCase().includes(".git"));
    const hasAuthFailure = activeVulns.some((v) => v.cweId === "CWE-307" || v.title.toLowerCase().includes("auth"));
    const hasSupplyChainRisk = activeVulns.some(
      (v) =>
        Boolean(v.cveId) ||
        v.cweId === "CWE-1104" ||
        v.cweId === "CWE-1395" ||
        /sbom|dependency|supply chain|cve-/i.test(v.title)
    );

    const owaspFw = buildOwaspFramework({
      exposure: hasExposure, cryptoFailure: hasCryptoFailure, injection: hasInjection,
      misconfig: hasMisconfig, authFailure: hasAuthFailure, supplyChainRisk: hasSupplyChainRisk,
    });

    const vulnsDto: ComplianceFinding[] = allVulns.map((v) => ({
      id: v.id, title: v.title, severity: v.severity as ComplianceFinding["severity"],
      status: v.status as ComplianceFinding["status"], cveId: v.cveId, cweId: v.cweId,
      cvssScore: v.cvssScore, affectedUrl: v.affectedUrl,
    }));
    const evaluatedFrameworks = evaluateCompliance(vulnsDto);
    const soc2Fw = toReportFramework(
      "soc2",
      "Selected Trust Services Criteria finding associations; not an audit.",
      evaluatedFrameworks.SOC2
    );
    const isoFw = toReportFramework(
      "iso27001",
      "Selected ISO/IEC 27001:2022 finding associations; not ISMS assessment.",
      evaluatedFrameworks.ISO27001
    );
    const pciFw = toReportFramework(
      "pci",
      "Legacy PCI DSS v4.0 finding associations; not v4.0.1 assessment.",
      evaluatedFrameworks.PCIDSS
    );
    const hipaaFw = toReportFramework(
      "hipaa",
      "Selected HIPAA safeguard associations; applicability not determined.",
      evaluatedFrameworks.HIPAA
    );

    const codeWindow = reportWindow(await listCodeAnalysesSummary(targetId, REPORT_LIMITS.codeAnalyses + 1, scope.workspaceId), REPORT_LIMITS.codeAnalyses);
    const codeAnalyses = codeWindow.records;

    const totalAudits = codeAnalyses.length;
    const passedGates = codeAnalyses.filter((c) => c.qualityGate === "PASSED").length;
    const failedGates = codeAnalyses.filter((c) => c.qualityGate === "FAILED").length;
    const qualityGatePassRate = reportGateRate(totalAudits, passedGates, failedGates);
    const totalLinesOfCode = codeAnalyses.reduce((sum, c) => sum + c.linesOfCode, 0);
    const totalTechnicalDebtMin = codeAnalyses.reduce((sum, c) => sum + c.technicalDebtMin, 0);
    const totalTechnicalDebtHours = Number((totalTechnicalDebtMin / 60).toFixed(1));

    const reportData = {
      generatedAt: new Date().toISOString(),
      evidenceBasis: "UNVERIFIED_RECORDED_FINDINGS",
      exportLimits: REPORT_LIMITS,
      scope,
      truncation: { ...truncation, codeAnalyses: codeWindow.truncated },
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
      return reportResponse(new Response(html, {
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Content-Disposition": `inline; filename="veydris-compliance-dossier-${Date.now()}.html"`,
          "X-Content-Type-Options": "nosniff",
          "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        },
      }), scope);
    }

    if (format === "csv") {
      return reportResponse(generateCsvResponse(reportData, searchParams.get("type")), scope);
    }

    if (format === "sarif") {
      return reportResponse(generateSarifResponse(reportData), scope);
    }

    return reportResponse(NextResponse.json(reportData), scope);
  } catch {
    return NextResponse.json(
      { error: "Failed to generate report" },
      { status: 500 }
    );
  }
}
