"use client";

import React, { useEffect, useState } from "react";
import {
  FileText,
  Printer,
  ShieldCheck,
  FileSpreadsheet,
  FileCode,
  Award,
  Globe,
  Layers,
  UserCheck,
  Shield,
  Code2,
} from "lucide-react";
import { TopHeader } from "@/components/layout/TopHeader";
import { BRAND } from "@/config/brand";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/Card";
import { getScoreGrade } from "@/lib/domain/calculator";
import { useCurrentUser } from "@/hooks/useCurrentUser";

interface ControlItem {
  id: string;
  name: string;
  status: "PASS" | "WARN" | "FAIL";
  note: string;
}

interface FrameworkItem {
  id: string;
  name: string;
  complianceScore: number;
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
  _count?: {
    vulnerabilities?: number;
  };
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
    qualityGatePassRate: number;
    totalLinesOfCode: number;
    totalTechnicalDebtHours: number;
  };
  frameworks: FrameworkItem[];
}

function getDefconLevel(avgScore: number) {
  if (avgScore >= 90) {
    return { level: "DEFCON 5", status: "Optimal Normal Operations", color: "text-emerald-400 border-emerald-500/30 bg-emerald-500/10" };
  }
  if (avgScore >= 75) {
    return { level: "DEFCON 4", status: "Elevated Security Watch", color: "text-blue-400 border-blue-500/30 bg-blue-500/10" };
  }
  if (avgScore >= 60) {
    return { level: "DEFCON 3", status: "Substantial Threat Vector Alert", color: "text-amber-400 border-amber-500/30 bg-amber-500/10" };
  }
  return { level: "DEFCON 2", status: "Severe Risk / Imminent Incident", color: "text-red-400 border-red-500/30 bg-red-500/10" };
}

function getScoreColorClass(score: number): string {
  if (score >= 90) return "text-emerald-400";
  if (score >= 70) return "text-amber-400";
  return "text-red-400";
}

function getSslBadgeVariant(sslStatus: string): "success" | "warning" | "danger" {
  if (sslStatus === "Valid") return "success";
  if (sslStatus === "Expiring") return "warning";
  return "danger";
}

function getControlBadgeVariant(status: string): "success" | "warning" | "CRITICAL" {
  if (status === "PASS") return "success";
  if (status === "WARN") return "warning";
  return "CRITICAL";
}

function computeReportPosture(
  scopedTargets: ReportTargetItem[],
  summary: ReportResponse["summary"] | undefined
) {
  const hasTargets = scopedTargets.length > 0;
  const avgScore = hasTargets
    ? Math.round(scopedTargets.reduce((acc, t) => acc + (t.securityScore || 0), 0) / scopedTargets.length)
    : 0;
  const grade = hasTargets ? getScoreGrade(avgScore) : "—";
  const defconLevel = hasTargets
    ? getDefconLevel(avgScore)
    : { level: "STANDBY", status: "No Targets Audited", color: "text-slate-300 border-navy-700 bg-navy-900" };
  const validSslCount = scopedTargets.filter((t) => t.sslStatus === "Valid").length;
  const tlsValidPct = hasTargets ? Math.round((validSslCount / scopedTargets.length) * 100) : 0;
  const totalVulns = summary?.totalVulnerabilities ?? 0;
  const remediationRate =
    totalVulns > 0 && summary
      ? Math.round(((summary.resolvedVulnerabilities ?? 0) / totalVulns) * 100)
      : 0;
  return { hasTargets, avgScore, grade, defconLevel, validSslCount, tlsValidPct, remediationRate };
}

export default function ReportsPage() {
  const sessionUser = useCurrentUser();
  const [report, setReport] = useState<ReportResponse | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [downloadingFormat, setDownloadingFormat] = useState<string | null>(null);
  const [selectedTargetId, setSelectedTargetId] = useState("ALL");
  const [targetsList, setTargetsList] = useState<{ id: string; name: string }[]>([]);
  const [allTargets, setAllTargets] = useState<ReportTargetItem[]>([]);
  const [activeReportTab, setActiveReportTab] = useState<"dossier" | "frameworks">("dossier");
  const [orgName, setOrgName] = useState(`${BRAND.name} Security Operations`);
  const [reportDates, setReportDates] = useState({ long: "", iso: "", year: "2026" });
  const [reportDigest, setReportDigest] = useState<string>("computing...");
  const [reportError, setReportError] = useState<string | null>(null);

  useEffect(() => {
    if (!report || !globalThis.crypto?.subtle) {
      setReportDigest("pending");
      return;
    }
    let cancelled = false;
    const encoded = new TextEncoder().encode(JSON.stringify(report.summary));
    globalThis.crypto.subtle
      .digest("SHA-256", encoded)
      .then((buf) => {
        if (cancelled) return;
        const hex = Array.from(new Uint8Array(buf))
          .map((b) => b.toString(16).padStart(2, "0"))
          .join("");
        setReportDigest(hex.slice(0, 40));
      })
      .catch(() => {
        if (!cancelled) setReportDigest("unavailable");
      });
    return () => {
      cancelled = true;
    };
  }, [report]);

  useEffect(() => {
    const now = new Date();
    setReportDates({
      long: now.toLocaleDateString("en-US", { year: "numeric", month: "long", day: "numeric" }),
      iso: now.toISOString().split("T")[0],
      year: String(now.getFullYear()),
    });
  }, []);

  const fetchTargetsList = async (signal?: AbortSignal) => {
    try {
      const res = await fetch("/api/targets", { signal });
      const data = await res.json().catch(() => null);
      if (!res.ok) {
        setReportError(data?.error || `Failed to load targets (HTTP ${res.status}).`);
        return;
      }
      if (Array.isArray(data)) {
        setAllTargets(data);
        setTargetsList(data.map((t: { id: string; name: string }) => ({ id: t.id, name: t.name })));
      }
    } catch (err) {
      if (err instanceof Error && err.name === "AbortError") return;
      setReportError("Network error loading targets inventory.");
    }
  };

  const fetchDynamicReport = async (targetId = selectedTargetId, signal?: AbortSignal) => {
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
      if (!res.ok) {
        setReportError(data?.error || `Failed to load report (HTTP ${res.status}).`);
        return;
      }
      if (data && !data.error && data.summary) {
        setReport(data);
      }
    } catch (err) {
      if (err instanceof Error && err.name === "AbortError") return;
      setReportError("Network error while loading compliance dossier.");
    } finally {
      if (!signal?.aborted) setIsLoading(false);
    }
  };

  useEffect(() => {
    const controller = new AbortController();
    fetchTargetsList(controller.signal);
    fetchDynamicReport(selectedTargetId, controller.signal);
    const saved = localStorage.getItem("veydris_org_name");
    if (saved) setOrgName(saved);
    else if (sessionUser.workspaceName) setOrgName(sessionUser.workspaceName);
    return () => controller.abort();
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

  const scopedTargets =
    selectedTargetId === "ALL"
      ? allTargets
      : allTargets.filter((t) => t.id === selectedTargetId);
  const {
    hasTargets,
    avgScore,
    grade,
    defconLevel,
    validSslCount,
    tlsValidPct,
    remediationRate,
  } = computeReportPosture(scopedTargets, report?.summary);

  return (
    <div className="flex flex-col min-h-screen">
      <div className="no-print">
        <TopHeader
          title="Compliance & Regulatory Reports"
          description="Audit scorecards, gap analysis, and one-click compliance export engine"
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
                CISO EXECUTIVE SECURITY AUDIT &amp; RISK DOSSIER
              </h1>
              <p className="text-xs font-semibold text-slate-600">
                Continuous DAST Testing &bull; Attack Surface Posture &bull; Empirical Telemetry
              </p>
            </div>
            <div className="text-right text-[11px] text-slate-600">
              <p className="font-bold text-slate-900 uppercase">CLASSIFICATION: CONFIDENTIAL</p>
              <p>Generated: {reportDates.long}</p>
              <p className="font-mono text-[10px]">Doc Ref: AUD-{BRAND.name.toUpperCase()}-{reportDates.year}-001</p>
            </div>
          </div>
          <div className="mt-3 grid grid-cols-4 gap-2 text-xs border border-slate-300 p-2.5 rounded bg-slate-50">
            <div><span className="font-bold text-slate-800">Overall Grade:</span> Grade {grade} ({avgScore}/100)</div>
            <div><span className="font-bold text-slate-800">Perimeter Scope:</span> {report?.summary?.totalTargets ?? 0} Targets</div>
            <div><span className="font-bold text-slate-800">Active Findings:</span> {report?.summary?.activeVulnerabilities ?? 0}</div>
            <div><span className="font-bold text-slate-800">Remediation Rate:</span> {remediationRate}%</div>
          </div>
        </div>

        {/* Dynamic Metric Strip */}
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 no-print">
          <Card>
            <CardContent className="p-4">
              <span className="text-xs text-slate-400">Total Audited Targets</span>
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
              <span className="text-xs text-slate-400">Remediated / Verified</span>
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
                <h3 className="text-base font-bold text-white">Audit Dossier &amp; Compliance Center</h3>
              </div>
              <p className="text-xs text-slate-400">
                Generate formal compliance documentation with live verified findings and CVSS telemetry directly from persistent workspace storage.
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
            Evaluating compliance controls against live workspace database...
          </div>
        )}

        {!isLoading && report && report.summary.totalTargets === 0 && (
          <div className="no-print p-4 rounded-xl border border-navy-800 bg-navy-900/70 text-xs text-slate-300">
            No monitored targets registered yet in this workspace. Register your first target in Targets &amp; ASM to populate target inventory metrics alongside compliance baselines.
          </div>
        )}

        {!isLoading && activeReportTab === "dossier" && (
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
                        Board &amp; Audit Committee Dossier
                      </span>
                    </div>
                    <h2 className="text-xl font-bold text-white leading-snug">
                      Perimeter Risk Governance &amp; Threat Posture Assessment
                    </h2>
                    <p className="text-xs text-slate-300 max-w-2xl leading-relaxed">
                      This formal security dossier consolidates continuous empirical dynamic application security testing (DAST), automated perimeter reconnaissance, and zero-day exposure monitoring across all production targets.
                    </p>
                  </div>

                  {/* Letter Grade Badge */}
                  <div className="flex flex-wrap items-center gap-4 shrink-0 w-full sm:w-auto bg-navy-950 p-4 rounded-xl border border-navy-800">
                    <div className="text-center">
                      <div className={`text-4xl font-black tracking-tight ${hasTargets ? "text-emerald-400" : "text-slate-300"}`}>
                        {grade}
                      </div>
                      <div className="text-[10px] font-bold text-slate-400 uppercase mt-0.5">
                        Security Grade
                      </div>
                    </div>
                    <div className="h-10 w-px bg-navy-800 hidden sm:block" />
                    <div className="space-y-1 min-w-0">
                      <div className="text-xs font-bold text-white flex flex-wrap items-center gap-1.5">
                        <span className={hasTargets ? "text-emerald-400" : "text-slate-300"}>
                          {hasTargets ? avgScore : "—"}
                        </span>
                        <span className="text-slate-400">/ 100 Posture Index</span>
                      </div>
                      <span className={`inline-block px-2 py-0.5 rounded text-[10px] font-bold border ${defconLevel.color}`}>
                        {defconLevel.level}: {defconLevel.status}
                      </span>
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
                  CISO Executive Summary &amp; Risk Posture Narrative
                </CardTitle>
              </CardHeader>
              <CardContent className="p-6 space-y-4 text-xs text-slate-300 leading-relaxed">
                <p>
                  {hasTargets ? (
                    <>
                      During the continuous testing window, {BRAND.name} Autonomous Security Platform conducted non-disruptive dynamic probes across <strong>{report?.summary?.totalTargets ?? 0} monitored target domains</strong>. The global perimeter posture score stands at <strong>{avgScore}/100 (Letter Grade {grade})</strong>, reflecting rigorous adherence to secure transmission baselines and perimeter hygiene.
                    </>
                  ) : (
                    <>
                      No monitored targets are currently registered in this workspace. Register your first domain or API in Targets &amp; ASM to generate an empirical posture index, compliance rollup, and executive dossier.
                    </>
                  )}
                </p>
                <p>
                  A cumulative total of <strong>{report?.summary?.totalVulnerabilities ?? 0} findings</strong> were evaluated. Through automated regression verification and targeted remediation patch deployments, <strong>{report?.summary?.resolvedVulnerabilities ?? 0} issues have been successfully remediated and verified live</strong>, yielding an overall resolution efficacy rate of <strong>{remediationRate}%</strong>.
                </p>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-2">
                  <div className="p-3 rounded-lg bg-navy-950 border border-navy-800 space-y-1">
                    <span className="text-slate-400 font-medium">Active Findings</span>
                    <div className="text-lg font-bold text-red-400">
                      {report?.summary?.activeVulnerabilities === 0 ? "0 Active" : `${report?.summary?.activeVulnerabilities ?? 0} Require Triage`}
                    </div>
                    <span className="text-[10px] text-slate-500">
                      {report?.summary?.activeVulnerabilities === 0 ? "No unresolved findings in scope" : "Open security findings tracked"}
                    </span>
                  </div>
                  <div className="p-3 rounded-lg bg-navy-950 border border-navy-800 space-y-1">
                    <span className="text-slate-400 font-medium">Remediation Velocity</span>
                    <div className="text-lg font-bold text-emerald-400">{remediationRate}% Resolved</div>
                    <span className="text-[10px] text-slate-500">Live verified via regression probes</span>
                  </div>
                  <div className="p-3 rounded-lg bg-navy-950 border border-navy-800 space-y-1">
                    <span className="text-slate-400 font-medium">Perimeter Resilience</span>
                    <div className={`text-lg font-bold ${tlsValidPct === 100 || scopedTargets.length === 0 ? "text-blue-400" : "text-amber-400"}`}>
                      {scopedTargets.length === 0 ? "No Targets" : `${tlsValidPct}% TLS Valid`}
                    </div>
                    <span className="text-[10px] text-slate-500">
                      {scopedTargets.length === 0
                        ? "Add targets to evaluate TLS"
                        : `${validSslCount}/${scopedTargets.length} targets with valid TLS`}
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
                    Sonar SAST &amp; Clean Code Quality Governance
                  </CardTitle>
                </CardHeader>
                <CardContent className="p-6 space-y-4">
                  <p className="text-xs text-slate-300 leading-relaxed">
                    Static Application Security Testing (SAST) and Clean as You Code audits were conducted across monitored codebases. Overall Quality Gate pass rate stands at <strong>{report.codeQuality.qualityGatePassRate}%</strong> across <strong>{report.codeQuality.totalAudits} audits</strong> covering <strong>{report.codeQuality.totalLinesOfCode} lines of code</strong>.
                  </p>
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-1">
                    <div className="p-3 rounded-lg bg-navy-950 border border-navy-800 space-y-1">
                      <span className="text-slate-400 text-xs">Quality Gate Pass Rate</span>
                      <div className={`text-lg font-bold font-mono ${report.codeQuality.qualityGatePassRate >= 80 ? "text-emerald-400" : "text-amber-400"}`}>
                        {report.codeQuality.qualityGatePassRate}%
                      </div>
                      <span className="text-[10px] text-slate-500">{report.codeQuality.passedGates} Passed / {report.codeQuality.failedGates} Failed</span>
                    </div>

                    <div className="p-3 rounded-lg bg-navy-950 border border-navy-800 space-y-1">
                      <span className="text-slate-400 text-xs">Audited LOC</span>
                      <div className="text-lg font-bold text-white font-mono">
                        {report.codeQuality.totalLinesOfCode}
                      </div>
                      <span className="text-[10px] text-slate-500">Across verified repositories</span>
                    </div>

                    <div className="p-3 rounded-lg bg-navy-950 border border-navy-800 space-y-1">
                      <span className="text-slate-400 text-xs">Technical Debt</span>
                      <div className="text-lg font-bold text-amber-400 font-mono">
                        {report.codeQuality.totalTechnicalDebtHours} hrs
                      </div>
                      <span className="text-[10px] text-slate-500">Remediation work estimate</span>
                    </div>

                    <div className="p-3 rounded-lg bg-navy-950 border border-navy-800 space-y-1">
                      <span className="text-slate-400 text-xs">Clean Code Standard</span>
                      <div className="text-lg font-bold text-emerald-400 font-mono">
                        Active
                      </div>
                      <span className="text-[10px] text-slate-500">SonarQube / SAST aligned</span>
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
                    Live endpoint perimeter health, SSL status, and target posture scores.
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
                      <th className="py-3 px-5 text-right">Audit Status</th>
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
                          <span className={getScoreColorClass(target.securityScore)}>
                            {target.securityScore} / 100 ({getScoreGrade(target.securityScore)})
                          </span>
                        </td>
                        <td className="py-3.5 px-5">
                          <Badge variant={getSslBadgeVariant(target.sslStatus)}>
                            {target.sslStatus}
                          </Badge>
                        </td>
                        <td className="py-3.5 px-5 font-semibold text-white">
                          {target._count?.vulnerabilities || 0} findings
                        </td>
                        <td className="py-3.5 px-5 text-right font-medium text-emerald-400">
                          Active Monitoring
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
                  Regulatory Framework Alignment Rollup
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
                        <span
                          className={`font-bold text-xs ${
                            fw.complianceScore >= 80 ? "text-emerald-400" : "text-amber-400"
                          }`}
                        >
                          {fw.complianceScore}%
                        </span>
                      </div>
                      <div className="w-full bg-navy-900 h-1.5 rounded-full overflow-hidden">
                        <div
                          className="bg-brand-500 h-full rounded-full"
                          style={{ width: `${fw.complianceScore}%` }}
                        />
                      </div>
                      <div className="text-[11px] text-slate-400 flex items-center justify-between">
                        <span>{fw.passingControls}/{fw.totalControls} Controls</span>
                        <span className={fw.complianceScore >= 80 ? "text-emerald-400 font-medium" : "text-amber-400 font-medium"}>
                          {fw.complianceScore >= 80 ? "Audit Compliant" : "Action Required"}
                        </span>
                      </div>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>

            {/* Executive Sign-Off & Attestation Block */}
            <Card className="border-navy-700 bg-navy-900/90">
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-white">
                  <UserCheck className="w-4 h-4 text-brand-400" />
                  Executive Audit Sign-Off &amp; Formal Attestation
                </CardTitle>
                <p className="text-xs text-slate-400 mt-0.5">
                  Formal sign-off blocks required for external auditor submission and SOC 2 / ISO 27001 auditor dossiers.
                </p>
              </CardHeader>
              <CardContent className="p-6 space-y-6">
                <div className="p-4 rounded-lg bg-navy-950 border border-navy-800 text-xs text-slate-300 leading-relaxed italic">
                  &quot;I hereby attest that the risk metrics, dynamic application tests, and vulnerability disclosures documented within this CISO Executive Dossier reflect live empirical observations from the {BRAND.name} security testing suite. Deficiencies have been evaluated against OWASP Top 10 and applicable compliance frameworks.&quot;
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-3 gap-6 pt-2">
                  <div className="space-y-3">
                    <div className="border-b border-navy-700 pb-2">
                      <div className="font-semibold text-white text-xs">Chief Information Security Officer</div>
                      <div className="text-[11px] text-slate-400 mt-1">Signature: __________________________</div>
                    </div>
                    <div className="text-[10px] font-mono text-slate-500">
                      Date: {reportDates.iso}
                    </div>
                  </div>

                  <div className="space-y-3">
                    <div className="border-b border-navy-700 pb-2">
                      <div className="font-semibold text-white text-xs">Lead Application Security Assessor</div>
                      <div className="text-[11px] text-slate-400 mt-1">Signature: __________________________</div>
                    </div>
                    <div className="text-[10px] font-mono text-slate-500">
                      Date: {reportDates.iso}
                    </div>
                  </div>

                  <div className="space-y-3">
                    <div className="border-b border-navy-700 pb-2">
                      <div className="font-semibold text-white text-xs">Governance &amp; Risk Compliance Officer</div>
                      <div className="text-[11px] text-slate-400 mt-1">Signature: __________________________</div>
                    </div>
                    <div className="text-[10px] font-mono text-slate-500">
                      Date: {reportDates.iso}
                    </div>
                  </div>
                </div>

                <div className="pt-4 border-t border-navy-800 flex items-center justify-between text-[11px] font-mono text-slate-500 flex-wrap gap-2">
                  <span>Cryptographic Integrity Hash: SHA256: {reportDigest}</span>
                  <span>Autonomous Engine: {BRAND.name} Enterprise DAST</span>
                </div>
              </CardContent>
            </Card>
          </div>
        )}

        {!isLoading && activeReportTab !== "dossier" && (
          /* Regulatory Frameworks Detailed Tables View */
          <div className="space-y-6">
            {report?.frameworks.map((framework) => (
              <Card key={framework.id}>
                <CardHeader className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                  <div>
                    <CardTitle>{framework.name}</CardTitle>
                    <p className="text-xs text-slate-400 mt-0.5">{framework.description}</p>
                  </div>
                  <div className="flex items-center gap-3">
                    <span className="text-xs text-slate-400">
                      Passing {framework.passingControls}/{framework.totalControls} Controls
                    </span>
                    <div
                      className={`text-lg font-bold px-3 py-1 rounded-lg border ${
                        framework.complianceScore >= 80
                          ? "text-emerald-400 bg-emerald-500/10 border-emerald-500/20"
                          : "text-amber-400 bg-amber-500/10 border-amber-500/20"
                      }`}
                    >
                      {framework.complianceScore}%
                    </div>
                  </div>
                </CardHeader>
                <CardContent className="p-0 overflow-x-auto">
                  <table className="w-full text-left text-xs text-slate-300">
                    <thead className="bg-navy-950 text-slate-400 border-b border-navy-800 uppercase tracking-wider text-[10px]">
                      <tr>
                        <th className="py-3 px-5">Control ID</th>
                        <th className="py-3 px-5">Requirement &amp; Control Name</th>
                        <th className="py-3 px-5">Live Audit Status</th>
                        <th className="py-3 px-5">Dynamic Evidence from Database</th>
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
                              {ctrl.status}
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
