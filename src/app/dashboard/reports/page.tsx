"use client";

import React, { useEffect, useState, useRef } from "react";
import {
  FileText,
  Printer,
  ShieldCheck,
  FileSpreadsheet,
  FileCode,
  Award,
  Globe,
  Layers,
  Shield,
  Code2,
} from "lucide-react";
import { TopHeader } from "@/components/layout/TopHeader";
import { BRAND } from "@/config/brand";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/Card";
import { hasRecordedPosture, summarizeRecordedPosture } from "@/lib/domain/targetAssessment";
import { getScoreGrade } from "@/lib/domain/calculator";
import { useCurrentUser } from "@/hooks/useCurrentUser";

interface ControlItem {
  id: string;
  name: string;
  status: "REVIEW_REQUIRED" | "NOT_ASSESSED";
  note: string;
}

interface FrameworkItem {
  id: string;
  name: string;
  complianceScore: null;
  reviewRequiredCount: number;
  notAssessedCount: number;
  passingControls: number;
  totalControls: number;
  description: string;
  controls: ControlItem[];
}

interface ReportTargetItem {
  id: string;
  name: string;
  url: string;
  environment: string;
  securityScore: number;
  sslStatus: string;
  vulnerabilities: Array<{ status: string }>;
}

interface ReportResponse {
  generatedAt: string;
  summary: {
    totalTargets: number;
    totalVulnerabilities: number;
    activeVulnerabilities: number;
    resolvedVulnerabilities: number;
  };
  codeQuality?: {
    totalAudits: number;
    passedGates: number;
    failedGates: number;
    qualityGatePassRate: number | null;
    totalLinesOfCode: number;
    totalTechnicalDebtHours: number;
  };
  frameworks: FrameworkItem[];
  targets: ReportTargetItem[];
}

function getScoreColorClass(score: number): string {
  if (score >= 90) return "text-emerald-400";
  if (score >= 70) return "text-amber-400";
  return "text-red-400";
}

function getSslBadgeVariant(sslStatus: string): "success" | "warning" | "danger" | "neutral" {
  if (sslStatus === "Unassessed") return "neutral";
  if (sslStatus === "Valid") return "success";
  if (sslStatus === "Expiring") return "warning";
  return "danger";
}

function getControlBadgeVariant(status: string): "warning" | "neutral" {
  return status === "REVIEW_REQUIRED" ? "warning" : "neutral";
}

function computeReportPosture(
  scopedTargets: ReportTargetItem[],
  summary: ReportResponse["summary"] | undefined
) {
  const posture = summarizeRecordedPosture(scopedTargets);
  const hasTargets = posture.count > 0;
  const avgScore = posture.average ?? 0;
  const grade = hasTargets ? getScoreGrade(avgScore) : "—";
  const validSslCount = posture.validTls;
  const tlsValidPct = posture.validTlsPercent ?? 0;
  const totalVulns = summary?.totalVulnerabilities ?? 0;
  const remediationRate =
    totalVulns > 0 && summary
      ? Math.round(((summary.resolvedVulnerabilities ?? 0) / totalVulns) * 100)
      : 0;
  return { hasTargets, avgScore, grade, validSslCount, tlsValidPct, remediationRate, recordedCount: posture.count };
}

export default function ReportsPage() {
  const sessionUser = useCurrentUser();
  const [report, setReport] = useState<ReportResponse | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [downloadingFormat, setDownloadingFormat] = useState<string | null>(null);
  const [selectedTargetId, setSelectedTargetId] = useState("ALL");
  const [targetsList, setTargetsList] = useState<{ id: string; name: string }[]>([]);
  const [activeReportTab, setActiveReportTab] = useState<"dossier" | "frameworks">("dossier");
  const [orgName, setOrgName] = useState(`${BRAND.name} Security Operations`);
  const [reportError, setReportError] = useState<string | null>(null);

  const reportRequest = useRef<AbortController | null>(null);

  const fetchTargetsList = async (signal?: AbortSignal) => {
    try {
      const res = await fetch("/api/targets", { signal });
      const data = await res.json().catch(() => null);
      if (!res.ok) {
        setReportError(data?.error || `Failed to load targets (HTTP ${res.status}).`);
        return;
      }
      if (Array.isArray(data)) {
        setTargetsList(data.map((t: { id: string; name: string }) => ({ id: t.id, name: t.name })));
      }
    } catch (err) {
      if (err instanceof Error && err.name === "AbortError") return;
      setReportError("Network error loading targets inventory.");
    }
  };

  const fetchDynamicReport = async (targetId = selectedTargetId) => {
    reportRequest.current?.abort();
    const controller = new AbortController();
    reportRequest.current = controller;
    const signal = controller.signal;
    setReport(null);
    setReportError(null);
    try {
      setIsLoading(true);
      const url =
        targetId !== "ALL"
          ? `/api/reports?format=json&targetId=${encodeURIComponent(targetId)}`
          : "/api/reports?format=json";
      const res = await fetch(url, { signal });
      if (res.status === 401) {
        window.location.assign("/login");
        return;
      }
      const data = await res.json().catch(() => null);
      if (signal.aborted) return;
      if (!res.ok) {
        setReportError(data?.error || `Failed to load report (HTTP ${res.status}).`);
        return;
      }
      if (data && !data.error && data.summary && Array.isArray(data.targets)) {
        setReport(data);
      } else {
        setReportError("Invalid report response.");
      }
    } catch (err) {
      if (signal.aborted) return;
      setReportError("Network error while loading report.");
    } finally {
      if (!signal.aborted) setIsLoading(false);
    }
  };

  useEffect(() => {
    const controller = new AbortController();
    fetchTargetsList(controller.signal);
    fetchDynamicReport(selectedTargetId);
    const saved = localStorage.getItem("veydris_org_name");
    if (saved) setOrgName(saved);
    else if (sessionUser.workspaceName) setOrgName(sessionUser.workspaceName);
    return () => {
      controller.abort();
      reportRequest.current?.abort();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sessionUser.workspaceName]);

  const handleTargetChange = (newTargetId: string) => {
    setSelectedTargetId(newTargetId);
    fetchDynamicReport(newTargetId);
  };

  const downloadCheckedReport = async (fmt: "csv" | "sarif", mime: string, ext: string) => {
    setDownloadingFormat(fmt);
    setReportError(null);
    try {
      const targetSuffix = selectedTargetId !== "ALL" ? `&targetId=${encodeURIComponent(selectedTargetId)}` : "";
      const res = await fetch(`/api/reports?format=${fmt}${targetSuffix}`);
      if (res.status === 401) {
        window.location.assign("/login");
        return;
      }
      if (!res.ok) {
        const errData = await res.json().catch(() => null);
        throw new Error(errData?.error || `Export failed (HTTP ${res.status})`);
      }
      const text = await res.text();
      const blob = new Blob([text], { type: mime });
      const dlUrl = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = dlUrl;
      a.download = `veydris-report-${new Date().toISOString().split("T")[0]}.${ext}`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(dlUrl);
    } catch (err) {
      setReportError(err instanceof Error ? err.message : `Failed to download ${fmt.toUpperCase()} report.`);
    } finally {
      setDownloadingFormat(null);
    }
  };

  const handleDownloadCsv = () => void downloadCheckedReport("csv", "text/csv;charset=utf-8", "csv");
  const handleDownloadSarif = () => void downloadCheckedReport("sarif", "application/sarif+json;charset=utf-8", "sarif");

  const handleDownloadJson = async () => {
    setDownloadingFormat("json");
    try {
      const url =
        selectedTargetId !== "ALL"
          ? `/api/reports?format=json&targetId=${encodeURIComponent(selectedTargetId)}`
          : "/api/reports?format=json";
      const res = await fetch(url);
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }
      const data = await res.json();
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
      const dlUrl = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = dlUrl;
      a.download = `veydris-compliance-report-${new Date().toISOString().split("T")[0]}.json`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(dlUrl);
    } catch (err) {
      setReportError(
        err instanceof Error ? err.message : "Failed to download JSON compliance report."
      );
    } finally {
      setDownloadingFormat(null);
    }
  };

  const handleExportDossierHtml = () => {
    const url =
      selectedTargetId !== "ALL"
        ? `/api/reports?format=html&targetId=${encodeURIComponent(selectedTargetId)}`
        : "/api/reports?format=html";
    window.open(url, "_blank", "noopener,noreferrer");
  };

  const handlePrintPdf = () => {
    window.print();
  };

  const scopedTargets = report?.targets ?? [];
  const {
    hasTargets,
    avgScore,
    grade,
    validSslCount,
    tlsValidPct,
    recordedCount,
    remediationRate,
  } = computeReportPosture(scopedTargets, report?.summary);

  return (
    <div className="flex flex-col min-h-screen">
      <div className="no-print">
        <TopHeader
          title="Compliance & Regulatory Reports"
          description="Stored evidence, selected framework associations and export tools"
          glossaryKey="compliance"
        />
      </div>

      <div className="p-4 sm:p-6 space-y-6 flex-1">
        {reportError && (
          <div role="alert" className="no-print p-3.5 rounded-xl bg-rose-950/40 border border-rose-500/30 text-xs text-rose-300 flex items-center justify-between gap-2">
            <span>{reportError}</span>
            <Button size="sm" variant="outline" onClick={() => fetchDynamicReport()}>
              Retry
            </Button>
          </div>
        )}
        {/* Print-Only Formal Corporate Dossier Header */}
        <div className="print-only border-b-2 border-slate-900 pb-4 mb-4">
          <div className="flex justify-between items-start">
            <div>
              <div className="text-xs font-bold text-slate-500 uppercase tracking-widest">{orgName}</div>
              <h1 className="text-xl font-black text-slate-900 tracking-tight mt-0.5">
                WORKSPACE SECURITY RECORD REVIEW
              </h1>
              <p className="text-xs font-semibold text-slate-600">
                Stored records · Provenance unverified · Not an audit
              </p>
            </div>
            <div className="text-right text-[11px] text-slate-600">
              <p className="font-bold text-slate-900 uppercase">CLASSIFICATION: CONFIDENTIAL</p>
              <p>Generated: {report?.generatedAt ?? "Unavailable"}</p>
            </div>
          </div>
          <div className="mt-3 grid grid-cols-4 gap-2 text-xs border border-slate-300 p-2.5 rounded bg-slate-50">
            <div><span className="font-bold text-slate-800">Overall Grade:</span> {hasTargets ? `Grade ${grade} (${avgScore}/100)` : "Not assessed"}</div>
            <div><span className="font-bold text-slate-800">Export scope:</span> {report?.summary?.totalTargets ?? 0} Targets</div>
            <div><span className="font-bold text-slate-800">Active Findings:</span> {report?.summary?.activeVulnerabilities ?? 0}</div>
            <div><span className="font-bold text-slate-800">Remediation Rate:</span> {remediationRate}%</div>
          </div>
        </div>

        {/* Dynamic Metric Strip */}
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 no-print">
          <Card>
            <CardContent className="p-4">
              <span className="text-xs text-slate-400">Registered targets</span>
              <div className="text-2xl font-bold text-white mt-1">
                {report?.summary?.totalTargets ?? "—"}
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="p-4">
              <span className="text-xs text-slate-400">Total Findings Recorded</span>
              <div className="text-2xl font-bold text-brand-400 mt-1">
                {report?.summary?.totalVulnerabilities ?? "—"}
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="p-4">
              <span className="text-xs text-slate-400">Active Vulnerabilities</span>
              <div className="text-2xl font-bold text-amber-400 mt-1">
                {report?.summary?.activeVulnerabilities ?? "—"}
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="p-4">
              <span className="text-xs text-slate-400">Marked resolved</span>
              <div className="text-2xl font-bold text-emerald-400 mt-1">
                {report?.summary?.resolvedVulnerabilities ?? "—"}
              </div>
            </CardContent>
          </Card>
        </div>

        {/* Export & View Selector Action Card */}
        <Card className="bg-gradient-to-r from-navy-900 to-navy-850 border-brand-500/20 no-print">
          <CardContent className="p-6 flex flex-col md:flex-row items-start md:items-center justify-between gap-4">
            <div className="space-y-1">
              <div className="flex items-center gap-2">
                <ShieldCheck className="w-5 h-5 text-brand-400" />
                <h3 className="text-base font-bold text-white">Evidence review &amp; exports</h3>
              </div>
              <p className="text-xs text-slate-400">
                Review stored findings and export selected framework associations. Manual, historical and imported records are not independently verified.
              </p>
            </div>

            <div className="flex items-center gap-2.5 flex-wrap">
              {/* Report Mode Tabs */}
              <div role="tablist" aria-label="Report display mode" className="flex rounded-lg bg-navy-950 p-1 border border-navy-800">
                <button
                  type="button"
                  role="tab"
                  aria-selected={activeReportTab === "dossier"}
                  onClick={() => setActiveReportTab("dossier")}
                  className={`min-h-[44px] sm:min-h-0 px-3 py-1.5 text-xs font-medium rounded flex items-center gap-1.5 transition-colors ${
                    activeReportTab === "dossier"
                      ? "bg-brand-600 text-white font-semibold shadow-sm"
                      : "text-slate-400 hover:text-white"
                  }`}
                >
                  <Award className="w-3.5 h-3.5" />
                  <span>CISO Dossier</span>
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={activeReportTab === "frameworks"}
                  onClick={() => setActiveReportTab("frameworks")}
                  className={`min-h-[44px] sm:min-h-0 px-3 py-1.5 text-xs font-medium rounded flex items-center gap-1.5 transition-colors ${
                    activeReportTab === "frameworks"
                      ? "bg-brand-600 text-white font-semibold shadow-sm"
                      : "text-slate-400 hover:text-white"
                  }`}
                >
                  <Layers className="w-3.5 h-3.5" />
                  <span>Frameworks</span>
                </button>
              </div>

              <select
                aria-label="Filter report by target scope"
                value={selectedTargetId}
                onChange={(e) => handleTargetChange(e.target.value)}
                className="h-10 sm:h-8 max-w-full px-2.5 rounded-lg bg-navy-950 border border-navy-800 text-xs text-slate-300 focus:outline-none focus:border-brand-500"
              >
                <option value="ALL">Scope: All Targets</option>
                {targetsList.map((t) => (
                  <option key={t.id} value={t.id}>
                    Scope: {t.name}
                  </option>
                ))}
              </select>

              <Button
                variant="outline"
                size="sm"
                onClick={handleDownloadCsv}
                isLoading={downloadingFormat === "csv"}
                className="gap-1.5"
              >
                <FileSpreadsheet className="w-4 h-4 text-emerald-400" />
                <span>CSV</span>
              </Button>

              <Button
                variant="outline"
                size="sm"
                onClick={handleDownloadSarif}
                isLoading={downloadingFormat === "sarif"}
                className="gap-1.5"
                title="Download OASIS SARIF v2.1.0 for GitHub Code Scanning"
              >
                <ShieldCheck className="w-4 h-4 text-purple-400" />
                <span>SARIF</span>
              </Button>

              <Button
                variant="outline"
                size="sm"
                onClick={handleDownloadJson}
                isLoading={downloadingFormat === "json"}
                className="gap-1.5"
              >
                <FileCode className="w-4 h-4 text-blue-400" />
                <span>JSON</span>
              </Button>

              <Button
                variant="outline"
                size="sm"
                onClick={handleExportDossierHtml}
                className="gap-1.5"
              >
                <FileText className="w-4 h-4 text-cyan-400" />
                <span>Dossier View</span>
              </Button>

              <Button
                variant="primary"
                size="sm"
                onClick={handlePrintPdf}
                className="gap-1.5"
              >
                <Printer className="w-4 h-4" />
                <span>Print / Save PDF</span>
              </Button>
            </div>
          </CardContent>
        </Card>

        {/* Loading State */}
        {isLoading && (
          <div className="text-center py-12 text-slate-300 text-sm">
            Mapping stored records to review topics...
          </div>
        )}

        {!isLoading && report && report.summary.totalTargets === 0 && (
          <div className="no-print p-4 rounded-xl border border-navy-800 bg-navy-900/70 text-xs text-slate-300">
            No registered targets in this scope. No control assessment has been performed.
          </div>
        )}

        {!isLoading && report && !reportError && activeReportTab === "dossier" && (
          /* CISO Executive Audit Dossier Mode */
          <div className="space-y-6">
            {/* Executive Posture Assessment Banner */}
            <Card className="border-brand-500/30 bg-gradient-to-br from-navy-900 via-navy-900 to-navy-850">
              <CardContent className="p-6">
                <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-6">
                  <div className="space-y-2">
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-mono font-semibold text-brand-400 uppercase tracking-widest">
                        {orgName}
                      </span>
                      <span className="text-xs text-slate-500">&bull;</span>
                      <span className="text-xs font-mono text-slate-400">
                        Workspace record summary
                      </span>
                    </div>
                    <h2 className="text-xl font-bold text-white leading-snug">
                      Recorded security posture
                    </h2>
                    <p className="text-xs text-slate-300 max-w-2xl leading-relaxed">
                      This summary describes stored records, not current verified security conditions. Historical evidence provenance is unresolved.
                    </p>
                  </div>

                  {/* Letter Grade Badge */}
                  <div className="flex flex-wrap items-center gap-4 shrink-0 w-full sm:w-auto bg-navy-950 p-4 rounded-xl border border-navy-800">
                    <div className="text-center">
                      <div className={`text-4xl font-black tracking-tight ${hasTargets ? "text-emerald-400" : "text-slate-300"}`}>
                        {grade}
                      </div>
                      <div className="text-[10px] font-bold text-slate-400 uppercase mt-0.5">
                        Stored grade
                      </div>
                    </div>
                    <div className="h-10 w-px bg-navy-800 hidden sm:block" />
                    <div className="space-y-1 min-w-0">
                      <div className="text-xs font-bold text-white flex flex-wrap items-center gap-1.5">
                        <span className={hasTargets ? "text-emerald-400" : "text-slate-300"}>
                          {hasTargets ? avgScore : "—"}
                        </span>
                        <span className="text-slate-400">/ 100 stored score</span>
                      </div>
                      <span className="text-xs text-slate-400">Provenance unverified</span>
                    </div>
                  </div>
                </div>
              </CardContent>
            </Card>

            {/* CISO Narrative & Executive Summary */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Award className="w-4 h-4 text-brand-400" />
                  Recorded findings summary
                </CardTitle>
              </CardHeader>
              <CardContent className="p-6 space-y-4 text-xs text-slate-300 leading-relaxed">
                <p>
                  {hasTargets ? (
                    <>
                      Recorded posture for <strong>{recordedCount} of {scopedTargets.length} registered targets</strong> averages <strong>{avgScore}/100 (Grade {grade})</strong>. This is a stored score, not evidence of complete or independently verified security coverage.
                    </>
                  ) : (
                    <>
                      No recorded target posture is available in this scope. Registration alone does not assess security.
                    </>
                  )}
                </p>
                <p>
                  A cumulative total of <strong>{report?.summary?.totalVulnerabilities ?? 0} findings</strong> were evaluated. <strong>{report?.summary?.resolvedVulnerabilities ?? 0} issues are marked resolved</strong>, yielding a recorded resolution rate of <strong>{remediationRate}%</strong>.
                </p>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-2">
                  <div className="p-3 rounded-lg bg-navy-950 border border-navy-800 space-y-1">
                    <span className="text-slate-400 font-medium">Active Findings</span>
                    <div className="text-lg font-bold text-red-400">
                      {report?.summary?.activeVulnerabilities === 0 ? "0 Active" : `${report?.summary?.activeVulnerabilities ?? 0} Require Triage`}
                    </div>
                    <span className="text-[10px] text-slate-500">
                      {report?.summary?.activeVulnerabilities === 0 ? "No active records in export" : "Open security findings tracked"}
                    </span>
                  </div>
                  <div className="p-3 rounded-lg bg-navy-950 border border-navy-800 space-y-1">
                    <span className="text-slate-400 font-medium">Recorded resolution</span>
                    <div className="text-lg font-bold text-emerald-400">{remediationRate}% Resolved</div>
                    <span className="text-[10px] text-slate-500">Based on recorded finding status</span>
                  </div>
                  <div className="p-3 rounded-lg bg-navy-950 border border-navy-800 space-y-1">
                    <span className="text-slate-400 font-medium">Recorded TLS status</span>
                    <div className={`text-lg font-bold ${tlsValidPct === 100 || scopedTargets.length === 0 ? "text-blue-400" : "text-amber-400"}`}>
                      {!hasTargets ? "Not assessed" : `${tlsValidPct}% TLS Valid`}
                    </div>
                    <span className="text-[10px] text-slate-500">
                      {!hasTargets ? "No recorded TLS observations" : `${validSslCount}/${recordedCount} recorded targets with valid TLS`}
                    </span>
                  </div>
                </div>
              </CardContent>
            </Card>

            {/* Clean as You Code & Sonar SAST Posture Card */}
            {report?.codeQuality && report.codeQuality.totalAudits > 0 && (
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Code2 className="w-4 h-4 text-brand-400" />
                    Recorded code analysis
                  </CardTitle>
                </CardHeader>
                <CardContent className="p-6 space-y-4">
                  <p className="text-xs text-slate-300 leading-relaxed">
                    Stored code analyses report a quality gate pass rate of <strong>{report.codeQuality.qualityGatePassRate ?? "—"}%</strong> across <strong>{report.codeQuality.totalAudits} analyses</strong> covering <strong>{report.codeQuality.totalLinesOfCode} lines of code</strong>.
                  </p>
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-1">
                    <div className="p-3 rounded-lg bg-navy-950 border border-navy-800 space-y-1">
                      <span className="text-slate-400 text-xs">Quality Gate Pass Rate</span>
                      <div className={`text-lg font-bold font-mono ${(report.codeQuality.qualityGatePassRate ?? 0) >= 80 ? "text-emerald-400" : "text-amber-400"}`}>
                        {report.codeQuality.qualityGatePassRate ?? "—"}%
                      </div>
                      <span className="text-[10px] text-slate-500">{report.codeQuality.passedGates} Passed / {report.codeQuality.failedGates} Failed</span>
                    </div>

                    <div className="p-3 rounded-lg bg-navy-950 border border-navy-800 space-y-1">
                      <span className="text-slate-400 text-xs">Audited LOC</span>
                      <div className="text-lg font-bold text-white font-mono">
                        {report.codeQuality.totalLinesOfCode}
                      </div>
                      <span className="text-[10px] text-slate-500">Across recorded analyses</span>
                    </div>

                    <div className="p-3 rounded-lg bg-navy-950 border border-navy-800 space-y-1">
                      <span className="text-slate-400 text-xs">Technical Debt</span>
                      <div className="text-lg font-bold text-amber-400 font-mono">
                        {report.codeQuality.totalTechnicalDebtHours} hrs
                      </div>
                      <span className="text-[10px] text-slate-500">Remediation work estimate</span>
                    </div>

                    <div className="p-3 rounded-lg bg-navy-950 border border-navy-800 space-y-1">
                      <span className="text-slate-400 text-xs">Recorded analyses</span>
                      <div className="text-lg font-bold text-emerald-400 font-mono">
                        {report.codeQuality.totalAudits}
                      </div>
                      <span className="text-[10px] text-slate-500">Provenance not independently verified</span>
                    </div>
                  </div>
                </CardContent>
              </Card>
            )}

            {/* Perimeter Attack Surface Breakdown Table */}
            <Card>
              <CardHeader className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div className="min-w-0">
                  <CardTitle className="flex items-center gap-2">
                    <Globe className="w-4 h-4 text-blue-400 shrink-0" />
                    Monitored Attack Surface Inventory
                  </CardTitle>
                  <p className="text-xs text-slate-400 mt-0.5">
                    Stored target status and scores; not verified current health.
                  </p>
                </div>
                <Badge variant="neutral">{scopedTargets.length} Endpoints in Scope</Badge>
              </CardHeader>
              <CardContent className="p-0 overflow-x-auto">
                <table className="w-full text-left text-xs text-slate-300">
                  <thead className="bg-navy-950 text-slate-400 border-b border-navy-800 uppercase tracking-wider text-[10px]">
                    <tr>
                      <th className="py-3 px-5">Target Name &amp; Hostname</th>
                      <th className="py-3 px-5">Environment</th>
                      <th className="py-3 px-5">Security Posture</th>
                      <th className="py-3 px-5">SSL / TLS Health</th>
                      <th className="py-3 px-5">Active Findings</th>
                      <th className="py-3 px-5 text-right">Record status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-navy-800">
                    {scopedTargets.length === 0 ? (
                      <tr>
                        <td colSpan={6} className="py-8 text-center text-slate-400">
                          No monitored targets in scope yet.
                        </td>
                      </tr>
                    ) : scopedTargets.map((target) => (
                      <tr key={target.id} className="hover:bg-navy-850/50 transition-colors">
                        <td className="py-3.5 px-5">
                          <div className="font-semibold text-white">{target.name}</div>
                          <div className="text-[11px] font-mono text-slate-400 mt-0.5">{target.url}</div>
                        </td>
                        <td className="py-3.5 px-5">
                          <span className="capitalize px-2 py-0.5 rounded text-[10px] font-medium bg-navy-800 text-slate-300 border border-navy-700">
                            {target.environment}
                          </span>
                        </td>
                        <td className="py-3.5 px-5 font-bold">
                          {hasRecordedPosture(target) ? <span className={getScoreColorClass(target.securityScore)}>
                            {target.securityScore} / 100 ({getScoreGrade(target.securityScore)})
                          </span> : <span className="text-slate-400">Not assessed</span>}
                        </td>
                        <td className="py-3.5 px-5">
                          <Badge variant={getSslBadgeVariant(target.sslStatus)}>
                            {target.sslStatus}
                          </Badge>
                        </td>
                        <td className="py-3.5 px-5 font-semibold text-white">
                          {target.vulnerabilities.length} records
                        </td>
                        <td className="py-3.5 px-5 text-right font-medium text-emerald-400">
                          Recorded inventory
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </CardContent>
            </Card>

            {/* Regulatory Crosswalk Summary */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Shield className="w-4 h-4 text-emerald-400" />
                  Framework review associations
                </CardTitle>
              </CardHeader>
              <CardContent className="p-5">
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
                  {report?.frameworks.map((fw) => (
                    <div
                      key={fw.id}
                      className="p-4 rounded-lg bg-navy-950 border border-navy-800 space-y-2"
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-semibold text-white text-xs">{fw.name}</span>
                      </div>
                      <p className="text-xs text-amber-300">{fw.reviewRequiredCount} to review</p>
                      <p className="text-xs text-slate-400">{fw.notAssessedCount} not assessed · {fw.totalControls} selected topics</p>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardHeader><CardTitle>Evidence limitations</CardTitle></CardHeader>
              <CardContent className="text-sm text-slate-300 space-y-2">
                <p>These records do not establish compliance, control effectiveness, remediation verification or current target security. No audit or attestation has been performed.</p>
                <p>Export limits: 500 targets, 2,000 findings per target, 1,000 code analyses. Results may be incomplete.</p>
              </CardContent>
            </Card>
          </div>
        )}

        {!isLoading && report && !reportError && activeReportTab !== "dossier" && (
          /* Regulatory Frameworks Detailed Tables View */
          <div className="space-y-6">
            {report?.frameworks.map((framework) => (
              <Card key={framework.id}>
                <CardHeader className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                  <div>
                    <CardTitle>{framework.name}</CardTitle>
                    <p className="text-xs text-slate-400 mt-0.5">{framework.description}</p>
                  </div>
                  <p className="text-xs text-slate-300">{framework.reviewRequiredCount} to review · {framework.notAssessedCount} not assessed</p>
                </CardHeader>
                <CardContent className="p-0 overflow-x-auto">
                  <table className="w-full text-left text-xs text-slate-300">
                    <thead className="bg-navy-950 text-slate-400 border-b border-navy-800 uppercase tracking-wider text-[10px]">
                      <tr>
                        <th className="py-3 px-5">Control ID</th>
                        <th className="py-3 px-5">Requirement &amp; Control Name</th>
                        <th className="py-3 px-5">Live Record status</th>
                        <th className="py-3 px-5">Recorded review signal</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-navy-800">
                      {framework.controls.map((ctrl) => (
                        <tr key={ctrl.id} className="hover:bg-navy-850/50 transition-colors">
                          <td className="py-3.5 px-5 font-mono text-slate-400 font-semibold">
                            {ctrl.id}
                          </td>
                          <td className="py-3.5 px-5 font-medium text-white">
                            {ctrl.name}
                          </td>
                          <td className="py-3.5 px-5">
                            <Badge variant={getControlBadgeVariant(ctrl.status)}>
                              {ctrl.status === "REVIEW_REQUIRED" ? "Review required" : "Not assessed"}
                            </Badge>
                          </td>
                          <td className="py-3.5 px-5 text-slate-400 font-mono text-[11px]">
                            {ctrl.note}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </CardContent>
              </Card>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
