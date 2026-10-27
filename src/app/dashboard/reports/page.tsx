"use client";

import React, { useEffect, useState } from "react";
import {
  FileText,
  Download,
  CheckCircle2,
  AlertTriangle,
  Printer,
  ShieldCheck,
  FileSpreadsheet,
  FileCode,
  RefreshCw,
} from "lucide-react";
import { TopHeader } from "@/components/layout/TopHeader";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/Card";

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

interface ReportResponse {
  generatedAt: string;
  summary: {
    totalTargets: number;
    totalVulnerabilities: number;
    activeVulnerabilities: number;
    resolvedVulnerabilities: number;
  };
  frameworks: FrameworkItem[];
}

export default function ReportsPage() {
  const [report, setReport] = useState<ReportResponse | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [downloadingFormat, setDownloadingFormat] = useState<string | null>(null);
  const [selectedTargetId, setSelectedTargetId] = useState("ALL");
  const [targetsList, setTargetsList] = useState<{ id: string; name: string }[]>([]);

  const fetchTargetsList = async () => {
    try {
      const res = await fetch("/api/targets");
      const data = await res.json();
      if (Array.isArray(data)) {
        setTargetsList(data.map((t: any) => ({ id: t.id, name: t.name })));
      }
    } catch {}
  };

  const fetchDynamicReport = async (targetId = selectedTargetId) => {
    try {
      setIsLoading(true);
      const url =
        targetId !== "ALL"
          ? `/api/reports?format=json&targetId=${targetId}`
          : "/api/reports?format=json";
      const res = await fetch(url);
      const data = await res.json();
      setReport(data);
    } catch (err) {
      console.error("Failed to load dynamic report", err);
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    fetchTargetsList();
    fetchDynamicReport();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleTargetChange = (newTargetId: string) => {
    setSelectedTargetId(newTargetId);
    fetchDynamicReport(newTargetId);
  };

  const handleDownloadCsv = () => {
    setDownloadingFormat("csv");
    const url =
      selectedTargetId !== "ALL"
        ? `/api/reports?format=csv&targetId=${selectedTargetId}`
        : "/api/reports?format=csv";
    window.location.href = url;
    setTimeout(() => setDownloadingFormat(null), 1000);
  };

  const handleDownloadJson = async () => {
    setDownloadingFormat("json");
    try {
      const url =
        selectedTargetId !== "ALL"
          ? `/api/reports?format=json&targetId=${selectedTargetId}`
          : "/api/reports?format=json";
      const res = await fetch(url);
      const data = await res.json();
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
      const dlUrl = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = dlUrl;
      a.download = `veydris-compliance-report-${new Date().toISOString().split("T")[0]}.json`;
      a.click();
      URL.revokeObjectURL(dlUrl);
    } finally {
      setDownloadingFormat(null);
    }
  };

  const handlePrintPdf = () => {
    window.print();
  };

  return (
    <div className="flex flex-col min-h-screen">
      <div className="no-print">
        <TopHeader
          title="Compliance & Regulatory Reports"
          description="Audit scorecards, gap analysis, and one-click compliance export engine"
        />
      </div>

      <div className="p-6 space-y-6 flex-1">
        {/* Print-Only Executive Summary Header */}
        <div className="print-only border-b-2 border-slate-900 pb-4 mb-4">
          <div className="flex justify-between items-start">
            <div>
              <h1 className="text-xl font-black text-slate-900 tracking-tight">VEYDRIS CYBERSECURITY PLATFORM</h1>
              <p className="text-xs font-semibold text-slate-600">Continuous Security Testing &amp; Vulnerability Governance</p>
            </div>
            <div className="text-right text-[11px] text-slate-600">
              <p className="font-bold text-slate-900 uppercase">Executive Audit Summary</p>
              <p>Generated: {new Date().toLocaleDateString("en-US", { year: "numeric", month: "long", day: "numeric" })}</p>
              <p>Classification: CONFIDENTIAL / INTERNAL USE</p>
            </div>
          </div>
          <div className="mt-3 grid grid-cols-4 gap-2 text-xs border border-slate-300 p-2.5 rounded bg-slate-50">
            <div><span className="font-bold text-slate-800">Audited Targets:</span> {report?.summary.totalTargets ?? 0}</div>
            <div><span className="font-bold text-slate-800">Total Findings:</span> {report?.summary.totalVulnerabilities ?? 0}</div>
            <div><span className="font-bold text-slate-800">Active Vulnerabilities:</span> {report?.summary.activeVulnerabilities ?? 0}</div>
            <div><span className="font-bold text-slate-800">Remediated / Verified:</span> {report?.summary.resolvedVulnerabilities ?? 0}</div>
          </div>
        </div>

        {/* Dynamic Metric Strip */}
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 no-print">
          <Card>
            <CardContent className="p-4">
              <span className="text-xs text-slate-400">Total Audited Targets</span>
              <div className="text-2xl font-bold text-white mt-1">
                {report?.summary.totalTargets ?? "—"}
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="p-4">
              <span className="text-xs text-slate-400">Total Findings Recorded</span>
              <div className="text-2xl font-bold text-brand-400 mt-1">
                {report?.summary.totalVulnerabilities ?? "—"}
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="p-4">
              <span className="text-xs text-slate-400">Active Vulnerabilities</span>
              <div className="text-2xl font-bold text-amber-400 mt-1">
                {report?.summary.activeVulnerabilities ?? "—"}
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="p-4">
              <span className="text-xs text-slate-400">Remediated / Verified</span>
              <div className="text-2xl font-bold text-emerald-400 mt-1">
                {report?.summary.resolvedVulnerabilities ?? "—"}
              </div>
            </CardContent>
          </Card>
        </div>

        {/* Export Action Card (Figma dash_row2_4.png) */}
        <Card className="bg-gradient-to-r from-navy-900 to-navy-850 border-brand-500/20 no-print">
          <CardContent className="p-6 flex flex-col md:flex-row items-start md:items-center justify-between gap-4">
            <div className="space-y-1">
              <div className="flex items-center gap-2">
                <ShieldCheck className="w-5 h-5 text-brand-400" />
                <h3 className="text-base font-bold text-white">Export Audit Evidence Package</h3>
              </div>
              <p className="text-xs text-slate-400">
                Generate formal compliance documentation with live verified findings and CVSS telemetry directly from SQLite.
              </p>
            </div>

            <div className="flex items-center gap-2.5 flex-wrap">
              <select
                value={selectedTargetId}
                onChange={(e) => handleTargetChange(e.target.value)}
                className="h-8 px-2.5 rounded-lg bg-navy-950 border border-navy-800 text-xs text-slate-300 focus:outline-none focus:border-brand-500"
              >
                <option value="ALL">Audit Scope: All Targets</option>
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
                <span>Export CSV</span>
              </Button>

              <Button
                variant="outline"
                size="sm"
                onClick={handleDownloadJson}
                isLoading={downloadingFormat === "json"}
                className="gap-1.5"
              >
                <FileCode className="w-4 h-4 text-blue-400" />
                <span>Export JSON</span>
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

        {/* Dynamic Framework Cards */}
        {isLoading ? (
          <div className="text-center py-12 text-slate-500 text-sm">
            Evaluating compliance controls against live SQLite database...
          </div>
        ) : (
          <div className="space-y-6">
            {report?.frameworks.map((framework) => (
              <Card key={framework.id}>
                <CardHeader className="flex items-center justify-between">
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
                          <td className="py-3 px-5 font-mono text-slate-400 font-semibold">
                            {ctrl.id}
                          </td>
                          <td className="py-3 px-5 font-medium text-white">
                            {ctrl.name}
                          </td>
                          <td className="py-3 px-5">
                            <Badge
                              variant={
                                ctrl.status === "PASS"
                                  ? "success"
                                  : ctrl.status === "WARN"
                                  ? "warning"
                                  : "CRITICAL"
                              }
                            >
                              {ctrl.status}
                            </Badge>
                          </td>
                          <td className="py-3 px-5 text-slate-400 font-mono text-[11px]">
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
