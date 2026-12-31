"use client";

import React, { useEffect, useState, useRef } from "react";
import {
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  CircleHelp,
  Download,
  RefreshCw,
  Layers,
  ClipboardList,
} from "lucide-react";
import { TopHeader } from "@/components/layout/TopHeader";
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/Card";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { useCurrentUser } from "@/hooks/useCurrentUser";
import {
  ComplianceFramework,
  ComplianceFrameworkResult,
} from "@/lib/compliance/complianceEngine";

interface ComplianceApiResponse {
  overallReadiness: null;
  totalReviewRequired: number;
  totalNotAssessed: number;
  findingsReviewed: number;
  findingLimit: number;
  totalControls: number;
  evaluatedAt: string;
  frameworks: Record<ComplianceFramework, ComplianceFrameworkResult>;
}

export default function CompliancePage() {
  const user = useCurrentUser();
  if (!user.loaded) return <p role="status" className="p-6 text-sm text-slate-400">Loading workspace compliance…</p>;
  if (!user.workspaceId) return <p role="alert" className="p-6 text-sm text-slate-300">Workspace context unavailable. Sign in again.</p>;
  return <ComplianceWorkspace key={JSON.stringify([user.workspaceId, user.email, user.role])} />;
}

function ComplianceWorkspace() {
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
    setData(null);
    try {
      const res = await fetch("/api/compliance", { signal: controller.signal });
      const json = await res.json().catch(() => null);
      if (controller.signal.aborted) return;
      if (!res.ok) {
        if (res.status === 401) {
          window.location.assign("/login");
          return;
        }
        throw new Error(json?.error || `Failed to load compliance audit data (HTTP ${res.status})`);
      }
      setData(json);
    } catch (err: unknown) {
      if (controller.signal.aborted) return;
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
    a.download = `veydris-control-review-${Date.now()}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const activeFrameworkData = data?.frameworks[activeTab];

  return (
    <div className="flex flex-col min-h-screen">
      <TopHeader workflow="compliance"
        title="Compliance review"
        description="Selected finding-to-control associations for manual investigation"
        glossaryKey="compliance"
      />

      <div className="p-4 sm:p-6 space-y-6 flex-1">
        <p className="text-sm text-slate-300 max-w-3xl">
          These are heuristic associations from stored records with unverified provenance. No matching finding does not establish a passing control. Applicability, effectiveness and compliance have not been assessed.
        </p>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4" aria-live="polite">
          {[
            { label: "Compliance readiness", value: "Not assessed", detail: "No control verification", Icon: CircleHelp },
            { label: "Review required", value: data?.totalReviewRequired, detail: "Matching active records", Icon: AlertTriangle },
            { label: "Not assessed", value: data?.totalNotAssessed, detail: "No matching active record", Icon: ClipboardList },
            { label: "Selected associations", value: data?.totalControls, detail: "Four framework mappings", Icon: Layers },
          ].map(({ label, value, detail, Icon }) => (
            <Card key={label}>
              <CardContent className="p-5 flex items-center justify-between gap-2">
                <div>
                  <span className="text-xs text-slate-400">{label}</span>
                  <div className="text-xl font-semibold text-white mt-1">{value ?? "—"}</div>
                  <div className="text-xs text-slate-400 mt-1">{detail}</div>
                </div>
                <Icon className="w-5 h-5 text-slate-400 shrink-0" aria-hidden="true" />
              </CardContent>
            </Card>
          ))}
        </div>
        {data && <p className="text-xs text-slate-400">Reviewed {data.findingsReviewed} stored finding records (limit {data.findingLimit}); results may be incomplete.</p>}

        {/* Framework Tabs & Actions Header */}
        <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3 pt-2">
          <div role="tablist" aria-label="Compliance frameworks" className="flex items-center gap-2 overflow-x-auto pb-1 sm:pb-0">
            {(
              [
                { id: "SOC2", label: "SOC 2 Type II" },
                { id: "ISO27001", label: "ISO/IEC 27001" },
                { id: "PCIDSS", label: "PCI DSS (legacy v4.0)" },
                { id: "HIPAA", label: "HIPAA Security" },
              ] as const
            ).map((f) => {
              const isSelected = activeTab === f.id;
              const reviewCount = data?.frameworks[f.id]?.reviewRequiredCount;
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
                    <span className="text-[10px] text-slate-300">{reviewCount} to review</span>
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
              <span>Export review (.json)</span>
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
                    Selected associations only; no control testing performed.
                  </p>
                </div>
                <p className="text-xs text-slate-300">{activeFrameworkData.reviewRequiredCount} to review · {activeFrameworkData.notAssessedCount} not assessed</p>
              </CardHeader>
              <CardContent className="p-0 overflow-x-auto">
                <table className="w-full text-left text-xs text-slate-300">
                  <thead className="bg-navy-950 text-slate-400 border-b border-navy-800 uppercase tracking-wider text-[10px]">
                    <tr>
                      <th className="py-3 px-5">Control Code</th>
                      <th className="py-3 px-5">Control Title &amp; Description</th>
                      <th className="py-3 px-5">Category</th>
                      <th className="py-3 px-5">Status</th>
                      <th className="py-3 px-5">Matching records</th>
                      <th className="py-3 px-5">Review guidance</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-navy-800">
                    {activeFrameworkData.controls.map((ctrl) => {
                      const needsReview = ctrl.status === "REVIEW_REQUIRED";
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
                            {needsReview ? (
                              <span className="inline-flex items-center gap-1.5 text-amber-300">
                                <ShieldAlert className="w-3.5 h-3.5" aria-hidden="true" /> Review required
                              </span>
                            ) : (
                              <span className="inline-flex items-center gap-1.5 text-slate-300">
                                <CircleHelp className="w-3.5 h-3.5" aria-hidden="true" /> Not assessed
                              </span>
                            )}
                          </td>
                          <td className="py-3.5 px-5">
                            {ctrl.linkedVulnerabilities.length === 0 ? (
                              <span className="text-slate-500 text-[11px]">No matching active records</span>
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
