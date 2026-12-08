"use client";

import React, { useEffect, useState, useRef } from "react";
import {
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  CheckCircle2,
  Download,
  RefreshCw,
  Layers,
  Award,
} from "lucide-react";
import { TopHeader } from "@/components/layout/TopHeader";
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/Card";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import {
  ComplianceFramework,
  ComplianceFrameworkResult,
} from "@/lib/compliance/complianceEngine";

interface ComplianceApiResponse {
  overallReadiness: number;
  totalCompliant: number;
  totalNonCompliant: number;
  totalControls: number;
  evaluatedAt: string;
  frameworks: Record<ComplianceFramework, ComplianceFrameworkResult>;
}

function getReadinessColor(percentage: number): string {
  if (percentage >= 85) return "text-emerald-400";
  if (percentage >= 70) return "text-brand-400";
  if (percentage >= 50) return "text-amber-400";
  return "text-red-400";
}

function getReadinessBarColor(percentage: number): string {
  if (percentage >= 85) return "bg-emerald-500";
  if (percentage >= 70) return "bg-brand-500";
  if (percentage >= 50) return "bg-amber-500";
  return "bg-red-500";
}

export default function CompliancePage() {
  const [data, setData] = useState<ComplianceApiResponse | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<ComplianceFramework>("SOC2");

  const abortRef = useRef<AbortController | null>(null);

  const loadComplianceData = async () => {
    if (abortRef.current) abortRef.current.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setIsLoading(true);
    setError(null);
    try {
      const res = await fetch("/api/compliance", { signal: controller.signal });
      const json = await res.json().catch(() => null);
      if (!res.ok) {
        if (res.status === 401) {
          window.location.assign("/login");
          return;
        }
        throw new Error(json?.error || `Failed to load compliance audit data (HTTP ${res.status})`);
      }
      setData(json);
    } catch (err: unknown) {
      if (err instanceof Error && err.name === "AbortError") return;
      setError(err instanceof Error ? err.message : "An unexpected error occurred");
    } finally {
      if (!controller.signal.aborted) {
        setIsLoading(false);
      }
    }
  };

  useEffect(() => {
    loadComplianceData();
    return () => {
      if (abortRef.current) abortRef.current.abort();
    };
  }, []);

  const handleExportJson = () => {
    if (!data) return;
    const blob = new Blob([JSON.stringify(data, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `veydris-compliance-dossier-${Date.now()}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const activeFrameworkData = data?.frameworks[activeTab];

  return (
    <div className="flex flex-col min-h-screen">
      <TopHeader
        title="Enterprise Compliance & Regulatory Audit Matrix"
        description="Continuous mapping of technical vulnerabilities against SOC 2 Type II, ISO 27001, PCI-DSS v4.0, and HIPAA Security Rule controls"
        glossaryKey="compliance"
      />

      <div className="p-4 sm:p-6 space-y-6 flex-1">
        {/* KPI Posture Metrics */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          <Card>
            <CardContent className="p-5 flex items-center justify-between">
              <div>
                <span className="text-xs text-slate-400">Overall Compliance Readiness</span>
                <div
                  className={`text-2xl font-bold mt-1 ${
                    error ? "text-slate-500" : getReadinessColor(data?.overallReadiness ?? 0)
                  }`}
                >
                  {isLoading && "..."}
                  {!isLoading && (error || !data ? "—" : `${data.overallReadiness}%`)}
                </div>
                <div className="text-[11px] text-slate-500 mt-0.5">Average across 4 standards</div>
              </div>
              <div className="w-10 h-10 rounded-lg bg-brand-500/10 flex items-center justify-center text-brand-400">
                <Award className="w-5 h-5" />
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardContent className="p-5 flex items-center justify-between">
              <div>
                <span className="text-xs text-slate-400">Compliant Controls</span>
                <div className="text-2xl font-bold text-emerald-400 mt-1">
                  {isLoading && "..."}
                  {!isLoading && (error || !data ? "—" : data.totalCompliant)}
                </div>
                <div className="text-[11px] text-emerald-400/80 mt-0.5">Zero active violations</div>
              </div>
              <div className="w-10 h-10 rounded-lg bg-emerald-500/10 flex items-center justify-center text-emerald-400">
                <CheckCircle2 className="w-5 h-5" />
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardContent className="p-5 flex items-center justify-between">
              <div>
                <span className="text-xs text-slate-400">Non-Compliant Controls</span>
                <div className="text-2xl font-bold text-rose-400 mt-1">
                  {isLoading && "..."}
                  {!isLoading && (error || !data ? "—" : data.totalNonCompliant)}
                </div>
                <div className="text-[11px] text-rose-400/80 mt-0.5">Blocked by open flaws</div>
              </div>
              <div className="w-10 h-10 rounded-lg bg-rose-500/10 flex items-center justify-center text-rose-400">
                <AlertTriangle className="w-5 h-5" />
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardContent className="p-5 flex items-center justify-between">
              <div>
                <span className="text-xs text-slate-400">Framework Coverage</span>
                <div className="text-2xl font-bold text-white mt-1">4 Standards</div>
                <div className="text-[11px] text-slate-400 mt-0.5">SOC2, ISO, PCI, HIPAA</div>
              </div>
              <div className="w-10 h-10 rounded-lg bg-navy-800 flex items-center justify-center text-brand-400">
                <Layers className="w-5 h-5" />
              </div>
            </CardContent>
          </Card>
        </div>

        {/* Framework Tabs & Actions Header */}
        <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3 pt-2">
          <div role="tablist" aria-label="Compliance frameworks" className="flex items-center gap-2 overflow-x-auto pb-1 sm:pb-0">
            {(
              [
                { id: "SOC2", label: "SOC 2 Type II" },
                { id: "ISO27001", label: "ISO/IEC 27001" },
                { id: "PCIDSS", label: "PCI-DSS v4.0" },
                { id: "HIPAA", label: "HIPAA Security" },
              ] as const
            ).map((f) => {
              const isSelected = activeTab === f.id;
              const readiness = data?.frameworks[f.id]?.readinessPercentage ?? 0;
              return (
                <button
                  key={f.id}
                  type="button"
                  role="tab"
                  aria-selected={isSelected}
                  onClick={() => setActiveTab(f.id)}
                  className={`min-h-[44px] px-4 py-2 rounded-lg text-xs font-semibold whitespace-nowrap transition-all border flex items-center gap-2 ${
                    isSelected
                      ? "bg-brand-600 border-brand-500 text-white shadow-sm"
                      : "bg-navy-950 border-navy-800 text-slate-400 hover:text-white hover:border-navy-700"
                  }`}
                >
                  <span>{f.label}</span>
                  {!isLoading && !error && data && (
                    <span
                      className={`text-[10px] px-1.5 py-0.2 rounded-full ${
                        readiness >= 80
                          ? "bg-emerald-500/20 text-emerald-300"
                          : "bg-amber-500/20 text-amber-300"
                      }`}
                    >
                      {readiness}%
                    </span>
                  )}
                </button>
              );
            })}
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <Button
              variant="outline"
              size="sm"
              onClick={loadComplianceData}
              disabled={isLoading}
              className="gap-1.5 text-xs h-9"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${isLoading ? "animate-spin" : ""}`} />
              <span>Re-Evaluate</span>
            </Button>
            <Button
              variant="primary"
              size="sm"
              onClick={handleExportJson}
              disabled={isLoading || !data}
              className="gap-1.5 text-xs h-9"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Export Audit Dossier (.json)</span>
            </Button>
          </div>
        </div>

        {/* Error State */}
        {error && (
          <div role="alert" className="p-4 rounded-xl bg-rose-950/40 border border-rose-500/30 text-rose-300 text-xs flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" />
              <span>{error}</span>
            </div>
            <Button size="sm" variant="outline" onClick={loadComplianceData} className="shrink-0">
              Retry
            </Button>
          </div>
        )}

        {/* Active Framework Details Card */}
        {isLoading && !activeFrameworkData && (
          <Card className="border-navy-800 animate-pulse">
            <CardContent className="p-6 space-y-4">
              <div className="h-5 w-56 bg-navy-800 rounded" />
              <div className="h-36 w-full bg-navy-950 rounded-lg border border-navy-850" />
            </CardContent>
          </Card>
        )}

        {activeFrameworkData && (
          <div className="space-y-6">
            <Card className="border-brand-500/20">
              <CardHeader className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
                <div>
                  <div className="flex items-center gap-2">
                    <ShieldCheck className="w-4 h-4 text-brand-400" />
                    <CardTitle>{activeFrameworkData.name}</CardTitle>
                    <Badge variant="INFO">{activeFrameworkData.version}</Badge>
                  </div>
                  <p className="text-xs text-slate-400 mt-1">
                    Continuous evaluation of technical controls mapped to discovered vulnerabilities.
                  </p>
                </div>
                <div className="flex items-center gap-3 w-full sm:w-auto">
                  <div className="text-right hidden sm:block">
                    <div className="text-xs text-slate-400">Framework Readiness</div>
                    <div
                      className={`text-xl font-extrabold ${getReadinessColor(
                        activeFrameworkData.readinessPercentage
                      )}`}
                    >
                      {activeFrameworkData.readinessPercentage}%
                    </div>
                  </div>
                  <div className="w-full sm:w-32 bg-navy-950 h-3 rounded-full overflow-hidden border border-navy-800">
                    <div
                      className={`h-full rounded-full transition-all duration-500 ${getReadinessBarColor(
                        activeFrameworkData.readinessPercentage
                      )}`}
                      style={{ width: `${activeFrameworkData.readinessPercentage}%` }}
                    />
                  </div>
                </div>
              </CardHeader>
              <CardContent className="p-0 overflow-x-auto">
                <table className="w-full text-left text-xs text-slate-300">
                  <thead className="bg-navy-950 text-slate-400 border-b border-navy-800 uppercase tracking-wider text-[10px]">
                    <tr>
                      <th className="py-3 px-5">Control Code</th>
                      <th className="py-3 px-5">Control Title &amp; Description</th>
                      <th className="py-3 px-5">Category</th>
                      <th className="py-3 px-5">Status</th>
                      <th className="py-3 px-5">Active Findings</th>
                      <th className="py-3 px-5">Remediation Guidance</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-navy-800">
                    {activeFrameworkData.controls.map((ctrl) => {
                      const isCompliant = ctrl.status === "COMPLIANT";
                      return (
                        <tr key={ctrl.id} className="hover:bg-navy-850/50 transition-colors">
                          <td className="py-3.5 px-5 font-mono font-bold text-white whitespace-nowrap">
                            <span className="px-2 py-1 rounded bg-navy-950 border border-navy-700 text-brand-300">
                              {ctrl.code}
                            </span>
                          </td>
                          <td className="py-3.5 px-5 max-w-xs">
                            <div className="font-semibold text-white">{ctrl.title}</div>
                            <div className="text-[11px] text-slate-400 mt-0.5 line-clamp-2">
                              {ctrl.description}
                            </div>
                          </td>
                          <td className="py-3.5 px-5 whitespace-nowrap">
                            <span className="text-slate-400 font-medium">{ctrl.category}</span>
                          </td>
                          <td className="py-3.5 px-5 whitespace-nowrap">
                            {isCompliant ? (
                              <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded text-[11px] font-semibold bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
                                <CheckCircle2 className="w-3.5 h-3.5" />
                                <span>Compliant</span>
                              </span>
                            ) : (
                              <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded text-[11px] font-semibold bg-rose-500/10 text-rose-400 border border-rose-500/20">
                                <ShieldAlert className="w-3.5 h-3.5" />
                                <span>Non-Compliant</span>
                              </span>
                            )}
                          </td>
                          <td className="py-3.5 px-5">
                            {ctrl.linkedVulnerabilities.length === 0 ? (
                              <span className="text-slate-500 text-[11px]">No violations</span>
                            ) : (
                              <div className="space-y-1">
                                {ctrl.linkedVulnerabilities.map((v) => (
                                  <div
                                    key={v.id}
                                    className="flex items-center gap-1.5 text-[11px] text-amber-300"
                                  >
                                    <span className="w-1.5 h-1.5 rounded-full bg-rose-500 shrink-0" />
                                    <span className="truncate max-w-[200px]" title={v.title}>
                                      {v.title}
                                    </span>
                                  </div>
                                ))}
                              </div>
                            )}
                          </td>
                          <td className="py-3.5 px-5 max-w-sm">
                            <p className="text-[11px] text-slate-300 leading-relaxed">
                              {ctrl.remediationSummary}
                            </p>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </CardContent>
            </Card>
          </div>
        )}
      </div>
    </div>
  );
}
