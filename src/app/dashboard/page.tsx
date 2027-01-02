"use client";

import React, { useEffect, useState, useRef } from "react";
import Link from "next/link";
import {
  Globe,
  ShieldAlert,
  CheckCircle2,
  TrendingUp,
  ArrowUpRight,
  Code2,
  Plus,
  Download,
  Zap,
} from "lucide-react";
import {
  AreaChart,
  Area,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
} from "recharts";
import { TopHeader } from "@/components/layout/TopHeader";
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/Card";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Modal } from "@/components/ui/Modal";
import { InfoTooltip } from "@/components/ui/InfoTooltip";
import { DashboardStatsDto, ScanJobDto, TargetDto, ScanProfile } from "@/types";
import { DefconThreatBanner } from "@/components/dashboard/DefconThreatBanner";
import { PostureMetricCard } from "@/components/dashboard/PostureMetricCard";
import { RecentScansTable } from "@/components/dashboard/RecentScansTable";
import { WidgetErrorBoundary } from "@/components/ui/WidgetErrorBoundary";
import { useCurrentUser, type CurrentUserSession } from "@/hooks/useCurrentUser";
import { isOperatorOrAdmin, ROLE_CAPABILITIES } from "@/config/rbac";
import { subscribeWorkspaceEvents } from "@/lib/events/subscribeWorkspaceEvents";
import { isCurrentDashboardRequest, matchesDashboardScope, scopedDashboardPath } from "@/lib/dashboard/scope";

function getQualityGateStatusInfo(codeQuality: DashboardStatsDto["codeQuality"]) {
  if (!codeQuality || codeQuality.totalAudits === 0) {
    return {
      textColor: "text-brand-400",
      text: "No recorded gate evidence",
    };
  }
  if (codeQuality.overallGateStatus === "NOT_CONFIGURED") {
    return { textColor: "text-slate-400", text: "Incomplete gate records" };
  }
  return {
    textColor: codeQuality.overallGateStatus === "PASSED" ? "text-emerald-400" : "text-red-400",
    text: codeQuality.qualityGatePassRate == null
      ? `${codeQuality.overallGateStatus} (incomplete gate records)`
      : `${codeQuality.overallGateStatus} (${codeQuality.qualityGatePassRate}% recorded pass rate)`,
  };
}

async function loadStatsAndTargets(activeScope: string, signal: AbortSignal) {
  const statsUrl = scopedDashboardPath("/api/stats", activeScope);
  const [statsRes, targetsRes] = await Promise.all([
    fetch(statsUrl, { signal }),
    fetch("/api/targets", { signal }),
  ]);
  signal.throwIfAborted();
  if (statsRes.status === 401 || targetsRes.status === 401) {
    return { unauthorized: true as const };
  }
  const [statsData, targetsData] = await Promise.all([
    statsRes.json().catch(() => null),
    targetsRes.json().catch(() => null),
  ]);
  return { unauthorized: false as const, statsRes, targetsRes, statsData, targetsData };
}

export default function DashboardOverviewPage() {
  const sessionUser = useCurrentUser();
  if (!sessionUser.loaded) return <p role="status" className="p-6 text-slate-400">Loading workspace overview…</p>;
  if (!sessionUser.workspaceId) return <p role="alert" className="p-6 text-slate-300">Workspace context unavailable. Sign in again.</p>;
  const sessionKey = JSON.stringify([sessionUser.workspaceId, sessionUser.email, sessionUser.role]);
  return <DashboardOverviewWorkspace key={sessionKey} sessionUser={sessionUser} />;
}

function DashboardOverviewWorkspace({ sessionUser }: Readonly<{ sessionUser: CurrentUserSession }>) {
  const canOperate = isOperatorOrAdmin(sessionUser.role);
  const roleSpec = ROLE_CAPABILITIES[sessionUser.role];

  const [stats, setStats] = useState<DashboardStatsDto | null>(null);
  const [recentScans, setRecentScans] = useState<ScanJobDto[]>([]);
  const [targets, setTargets] = useState<TargetDto[]>([]);
  const [targetsLoaded, setTargetsLoaded] = useState(false);
  const [scopeTargetId, setScopeTargetId] = useState<string>("ALL");
  const [dashboardError, setDashboardError] = useState<string | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);
  const [exporting, setExporting] = useState(false);
  const [loading, setLoading] = useState(true);
  const [sessionExpired, setSessionExpired] = useState(false);

  // New Scan Modal State
  const [isScanModalOpen, setIsScanModalOpen] = useState(false);
  const [selectedTargetId, setSelectedTargetId] = useState("");
  const [customUrl, setCustomUrl] = useState("");
  const [selectedProfile, setSelectedProfile] = useState<ScanProfile>("OWASP_TOP_10");
  const [isScanning, setIsScanning] = useState(false);
  const [scanModalError, setScanModalError] = useState<string | null>(null);

  // Instant Onboarding Quick Scan State
  const [quickUrl, setQuickUrl] = useState("");
  const [isQuickScanning, setIsQuickScanning] = useState(false);
  const [quickError, setQuickError] = useState<string | null>(null);
  const fetchAbortRef = useRef<AbortController | null>(null);
  const lifetimeRef = useRef(new AbortController());
  const scopeTargetRef = useRef<string>("ALL");

  const fetchDashboardData = async (explicitScopeId?: string) => {
    if (lifetimeRef.current.signal.aborted) return;
    const activeScope = explicitScopeId ?? scopeTargetRef.current;
    fetchAbortRef.current?.abort();
    const controller = new AbortController();
    fetchAbortRef.current = controller;
    setDashboardError(null);
    setLoading(true);
    try {
      const outcome = await loadStatsAndTargets(activeScope, controller.signal);
      if (!isCurrentDashboardRequest(controller.signal, activeScope, scopeTargetRef.current)) return;
      if (outcome.unauthorized) {
        setSessionExpired(true);
        window.location.assign("/login");
        return;
      }
      const { statsRes, targetsRes, statsData, targetsData } = outcome;
      const validStats = statsRes.ok && matchesDashboardScope(statsData, activeScope);
      const validTargets = targetsRes.ok && Array.isArray(targetsData);
      if (!validStats || !validTargets) {
        setDashboardError(statsData?.error || targetsData?.error || "Unable to load records for the selected scope.");
      }
      setStats(validStats ? statsData : null);
      setRecentScans(validStats && Array.isArray(statsData.recentScans) ? statsData.recentScans : []);
      if (validTargets) {
        setTargets(targetsData);
        setTargetsLoaded(true);
      } else {
        setTargetsLoaded(false);
      }
    } catch {
      if (!isCurrentDashboardRequest(controller.signal, activeScope, scopeTargetRef.current)) return;
      setStats(null);
      setRecentScans([]);
      setTargetsLoaded(false);
      setDashboardError("Network error while loading workspace records.");
    } finally {
      if (isCurrentDashboardRequest(controller.signal, activeScope, scopeTargetRef.current)) setLoading(false);
    }
  };

  const handleQuickInstantScan = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = quickUrl.trim();
    if (!trimmed) return;
    const { signal } = lifetimeRef.current;
    setIsQuickScanning(true);
    setQuickError(null);
    try {
      const res = await fetch("/api/scans?wait=true", {
        method: "POST",
        signal,
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          targetUrl: trimmed,
          profile: "OWASP_TOP_10",
          mockMode: true,
        }),
      });
      const data = await res.json().catch(() => null);
      if (signal.aborted) return;
      if (!res.ok) {
        setQuickError(data?.error || "Quick security scan failed.");
        return;
      }
      setQuickUrl("");
      await fetchDashboardData();
    } catch (err) {
      if (!signal.aborted) setQuickError(err instanceof Error ? err.message : "Failed to run quick scan");
    } finally {
      if (!signal.aborted) setIsQuickScanning(false);
    }
  };

  useEffect(() => {
    const lifetime = new AbortController();
    lifetimeRef.current = lifetime;
    fetchDashboardData();
    const unsubscribe = subscribeWorkspaceEvents(() => {
      void fetchDashboardData();
    });

    return () => {
      lifetime.abort();
      unsubscribe();
      if (fetchAbortRef.current) fetchAbortRef.current.abort();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleLaunchScan = async (e: React.FormEvent) => {
    e.preventDefault();
    const { signal } = lifetimeRef.current;
    setIsScanning(true);
    setScanModalError(null);
    const trimmedCustom = customUrl.trim();
    if (selectedTargetId && !targets.some((target) => target.id === selectedTargetId)) {
      setScanModalError("The selected target is no longer available. Choose a target again.");
      setIsScanning(false);
      return;
    }
    try {
      const res = await fetch("/api/scans", {
        method: "POST",
        signal,
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          targetId: selectedTargetId || undefined,
          targetUrl: !selectedTargetId ? trimmedCustom : undefined,
          profile: selectedProfile,
          mockMode: true,
        }),
      });
      const data = await res.json().catch(() => null);
      if (signal.aborted) return;
      if (!res.ok) {
        setScanModalError(data?.error || `Failed to launch scan (HTTP ${res.status}).`);
        return;
      }
      setCustomUrl("");
      setIsScanModalOpen(false);
      await fetchDashboardData();
    } catch (err) {
      if (!signal.aborted) setScanModalError(err instanceof Error ? err.message : "Network error launching scan.");
    } finally {
      if (!signal.aborted) setIsScanning(false);
    }
  };

  const handleExportExecutiveBrief = async () => {
    const exportScope = scopeTargetRef.current;
    const { signal } = lifetimeRef.current;
    setExportError(null);
    setExporting(true);
    try {
      const res = await fetch(scopedDashboardPath("/api/reports?format=html", exportScope), { signal });
      if (signal.aborted) return;
      if (!res.ok) {
        const data = await res.json().catch(() => null);
        if (signal.aborted) return;
        setExportError(data?.error || `Export failed (HTTP ${res.status}).`);
        return;
      }
      const html = await res.text();
      if (signal.aborted) return;
      if (exportScope !== scopeTargetRef.current) {
        setExportError("Scope changed during export. Request the report again for the selected scope.");
        return;
      }
      const blob = new Blob([html], { type: "text/html;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `veydris-executive-brief-${new Date().toISOString().slice(0, 10)}.html`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
    } catch (err) {
      if (!signal.aborted) setExportError(err instanceof Error ? err.message : "Failed to export executive brief.");
    } finally {
      if (!signal.aborted) setExporting(false);
    }
  };

  if (sessionExpired) {
    return (
      <p role="alert" className="p-6 text-slate-200">
        Your session expired. <a className="underline" href="/login">Sign in again</a> to view workspace records.
      </p>
    );
  }

  const pieData = stats
    ? [
        { name: "Critical", value: stats.severityBreakdown.critical, color: "#ef4444" },
        { name: "High", value: stats.severityBreakdown.high, color: "#f97316" },
        { name: "Medium", value: stats.severityBreakdown.medium, color: "#eab308" },
        { name: "Low", value: stats.severityBreakdown.low, color: "#06b6d4" },
        { name: "Info", value: stats.severityBreakdown.info, color: "#94a3b8" },
      ]
    : [];

  let activeScopeLabel: string | undefined;
  if (stats?.scopedTarget) {
    activeScopeLabel = `${stats.scopedTarget.name} (${stats.scopedTarget.url})`;
  } else if (targets.length > 0) {
    activeScopeLabel = `All ${targets.length} registered targets`;
  }

  return (
    <div className="flex flex-col min-h-screen">
      <TopHeader workflow="overview"
        title="Security Operations Overview"
        description="Review registered assets, recorded findings and local engineering evidence"
        glossaryKey="devsecops"
        onNewScanClick={canOperate ? () => setIsScanModalOpen(true) : undefined}
      />

      <div className="p-4 sm:p-6 space-y-6 flex-1">
        <section aria-labelledby="page-check-entry" className="flex flex-wrap items-center justify-between gap-3 rounded-xl bg-[#FAF9F6] p-4 text-[#191817]">
          <div>
            <h2 id="page-check-entry" className="text-xl font-semibold">Check a page</h2>
            <p>Save local measurements and verify a fix across two releases.</p>
          </div>
          <Link href="/dashboard/page-checks" className="inline-flex min-h-11 items-center rounded bg-[#2548D8] px-4 font-semibold text-white">
            Open page checks
          </Link>
        </section>
        {dashboardError && (
          <div role="alert" className="p-3.5 rounded-xl bg-rose-950/40 border border-rose-500/30 text-xs text-rose-300 flex items-center justify-between gap-3">
            <span>{dashboardError}</span>
            <Button size="sm" variant="outline" onClick={() => fetchDashboardData()} className="shrink-0">
              Retry
            </Button>
          </div>
        )}
        <p className="text-sm text-slate-300" role="status">Live network scanning is paused. Simulations, local analysis and imported performance evidence remain available.</p>
        {exportError && <p role="alert" className="text-sm text-rose-300">{exportError}</p>}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2 px-3 py-1.5 rounded-lg bg-navy-900 border border-navy-800 text-xs">
            <span className="text-white font-semibold">
              {sessionUser.workspaceName || "Security Workspace"}
            </span>
            <span className="px-1.5 py-0.5 rounded font-mono text-[10px] font-bold bg-navy-800 text-slate-300 border border-navy-700">
              {sessionUser.plan || "FREE"}
            </span>
            <span className={`px-2 py-0.5 rounded font-mono text-[10px] font-bold border ${roleSpec.badgeClasses}`}>
              {sessionUser.role}
            </span>
            <span className="text-slate-400 hidden md:inline">&bull; {roleSpec.summary}</span>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 min-w-0 max-w-full">
            {(targets.length > 0 || scopeTargetId !== "ALL") && (
              <div className="flex flex-wrap items-center gap-2 min-w-0 max-w-full">
                <label htmlFor="dashboard-scope-select" className="text-[11px] font-medium text-slate-400 shrink-0">
                  Target Scope:
                </label>
                <select
                  id="dashboard-scope-select"
                  value={scopeTargetId}
                  onChange={(e) => {
                    const nextScope = e.target.value;
                    scopeTargetRef.current = nextScope;
                    setScopeTargetId(nextScope);
                    setStats(null);
                    setRecentScans([]);
                    setExportError(null);
                    void fetchDashboardData(nextScope);
                  }}
                  className="h-9 px-2.5 rounded-lg bg-navy-900 border border-navy-700 text-xs text-white focus:outline-none focus:border-brand-500 w-full sm:w-auto max-w-full sm:max-w-[260px]"
                >
                  <option value="ALL">All registered targets ({targets.length})</option>
                  {scopeTargetId !== "ALL" && !targets.some((t) => t.id === scopeTargetId) && (
                    <option value={scopeTargetId}>Selected target unavailable</option>
                  )}
                  {targets.map((t) => (
                    <option key={t.id} value={t.id}>
                      {t.name} ({t.url})
                    </option>
                  ))}
                </select>
              </div>
            )}
            <Button
              variant="outline"
              size="sm"
              onClick={handleExportExecutiveBrief}
              disabled={!stats || loading}
              isLoading={exporting}
              className="gap-1.5 text-xs border-navy-700 text-slate-200 hover:text-white"
            >
              <Download className="w-3.5 h-3.5 text-brand-400" />
              <span>Export selected scope</span>
            </Button>
          </div>
        </div>

        <p role="status" className="text-xs text-slate-400">{loading ? "Loading selected scope…" : "Finding summaries reflect up to 5,000 stored records, not complete assessment coverage."}</p>
        <section className="rounded-xl border border-brand-500/30 bg-navy-900 p-5 space-y-3">
          <h2 className="text-xl font-semibold text-white">What are you working on?</h2>
          <div className="grid gap-3 md:grid-cols-2">
            {[
              ["/dashboard/review", "Check my release", "Test a local page, compare two builds and record what worked."],
              ["/dashboard/code-analysis", "Review my code", "Inspect a changed file and check the flagged lines."],
              ["/dashboard/supply-chain", "Check my packages", "Review the versions your app depends on."],
              ["/dashboard/reports", "Review saved findings", "Check the app, scope and date before sharing evidence."],
            ].map(([href, label, description]) => <Link key={href} href={href} className="rounded-lg border border-navy-700 p-4 hover:border-brand-400 focus-visible:ring-2">
              <strong className="block text-brand-300">{label}</strong>
              <span className="text-sm text-slate-300">{description}</span>
            </Link>)}
          </div>
        </section>
        {targetsLoaded && targets.length === 0 && !dashboardError && (
          <div className="space-y-3">
            {canOperate && <Link className="inline-flex items-center gap-2 text-sm text-brand-300" href="/dashboard/targets"><Plus className="h-4 w-4" />Manage Targets</Link>}
            <details className="rounded-lg border border-navy-700 p-4">
              <summary className="cursor-pointer text-sm text-slate-300">Optional practice with sample findings</summary>
              <h3 className="my-3 font-semibold text-white">Explore a Sample Security Scan</h3>
              <p className="mb-3 text-sm text-slate-300">This exercise does not test your website.</p>
              {canOperate ? (
                <form onSubmit={handleQuickInstantScan} className="space-y-2">
                  <div className="flex flex-col sm:flex-row gap-2.5">
                    <input
                      type="url"
                      required
                      value={quickUrl}
                      onChange={(e) => setQuickUrl(e.target.value)}
                      placeholder="https://yourapp.com"
                      aria-label="Target URL for sample simulation"
                      className="flex-1 h-11 px-3.5 rounded-lg bg-navy-950 border border-navy-700 text-xs sm:text-sm font-mono text-white placeholder-slate-500 focus:outline-none focus:border-brand-500"
                    />
                    <Button
                      type="submit"
                      variant="primary"
                      size="md"
                      isLoading={isQuickScanning}
                      className="min-h-[44px] px-5 gap-2 shadow-lg shadow-brand-600/20 shrink-0"
                    >
                      <Zap className="w-4 h-4" />
                      <span>{isQuickScanning ? "Running simulation..." : "Run simulation"}</span>
                    </Button>
                  </div>
                  {quickError && (
                    <p role="alert" className="text-xs text-rose-400">
                      {quickError}
                    </p>
                  )}
                </form>
              ) : (
                <span className="inline-block text-[11px] text-slate-400 px-3 py-2 rounded-lg bg-navy-900 border border-navy-800">
                  Read-only AUDITOR access: ask your Workspace ADMIN or OPERATOR to add targets.
                </span>
              )}
            </details>
          </div>
        )}

        {/* Real-Time SOC Threat Level Banner (DEFCON Posture) */}
        {stats && (
          <DefconThreatBanner
            stats={stats}
            targetLabel={activeScopeLabel}
            onRunAuditClick={canOperate ? () => setIsScanModalOpen(true) : undefined}
          />
        )}

        {/* KPI Metric Strip (Figma Row 1) */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          {/* Card 1: Monitored Targets */}
          <Card>
            <CardContent className="p-5 flex items-center justify-between">
              <div className="space-y-1">
                <div className="flex items-center gap-1.5">
                  <span className="text-xs font-medium text-slate-400">Registered Targets</span>
                  <InfoTooltip glossaryKey="asm" />
                </div>
                <div className="text-2xl font-bold text-white">
                  {stats?.totalTargets ?? "—"}
                </div>
                <div className="flex items-center gap-1 text-[11px] text-emerald-400">
                  <TrendingUp className="w-3 h-3" />
                  <span>Workspace inventory</span>
                </div>
              </div>
              <div className="w-10 h-10 rounded-lg bg-navy-800 border border-navy-700 flex items-center justify-center text-slate-300">
                <Globe className="w-5 h-5 text-brand-400" />
              </div>
            </CardContent>
          </Card>

          {/* Card 2: Active Vulnerabilities */}
          <Card>
            <CardContent className="p-5 flex items-center justify-between">
              <div className="space-y-1">
                <div className="flex items-center gap-1.5">
                  <span className="text-xs font-medium text-slate-400">Open finding records</span>
                  <InfoTooltip glossaryKey="dast" />
                </div>
                <div className="text-2xl font-bold text-white">
                  {stats?.activeVulnerabilities ?? "—"}
                </div>
                <div className="flex items-center gap-1.5 text-[11px]">
                  <span className="text-red-400 font-semibold">{stats?.criticalVulnerabilities ?? "—"} Critical</span>
                  <span className="text-slate-500">•</span>
                  <span className="text-orange-400 font-semibold">{stats?.highVulnerabilities ?? "—"} High</span>
                </div>
              </div>
              <div className="w-10 h-10 rounded-lg bg-red-500/10 border border-red-500/20 flex items-center justify-center text-red-400">
                <ShieldAlert className="w-5 h-5" />
              </div>
            </CardContent>
          </Card>

          {/* Card 3: Posture Score */}
          <PostureMetricCard
            stats={stats}
            scopeLabel={stats?.scopedTarget?.name || (targets.length > 0 ? `All ${targets.length} Targets` : undefined)}
          />

          {/* Card 4: Remediated Issues */}
          <Card>
            <CardContent className="p-5 flex items-center justify-between">
              <div className="space-y-1">
                <span className="text-xs font-medium text-slate-400">Recorded resolutions</span>
                <div className="text-2xl font-bold text-white">
                  {stats?.resolvedIssues ?? "—"}
                </div>
                <div className="text-[11px] text-brand-400 font-medium">
                  Marked resolved in records
                </div>
              </div>
              <div className="w-10 h-10 rounded-lg bg-blue-500/10 border border-blue-500/20 flex items-center justify-center text-blue-400">
                <CheckCircle2 className="w-5 h-5 text-emerald-400" />
              </div>
            </CardContent>
          </Card>
        </div>

        {/* Analytics Charts Section (Figma Row 2) */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {/* Posture Trend Chart (2 cols) */}
          <PostureTrendCard stats={stats} loading={loading} />

          {/* Severity Distribution Donut */}
          <Card>
            <CardHeader>
              <div>
                <CardTitle>Severity Distribution</CardTitle>
                <p className="text-xs text-slate-400 mt-0.5">Active vulnerabilities by impact</p>
              </div>
            </CardHeader>
            <CardContent className="p-5 flex flex-col items-center justify-center">
              <div className="h-44 w-full flex items-center justify-center">
                {!stats && <p className="text-xs text-slate-400">{loading ? "Loading records…" : "Records unavailable"}</p>}
                {stats && (pieData.reduce((sum, item) => sum + item.value, 0) === 0 ? (
                  <p className="text-xs text-slate-400">Zero active vulnerabilities recorded.</p>
                ) : (
                <WidgetErrorBoundary title="Severity Distribution Chart">
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie
                        data={pieData}
                        cx="50%"
                        cy="50%"
                        innerRadius={45}
                        outerRadius={70}
                        paddingAngle={4}
                        dataKey="value"
                      >
                        {pieData.map((entry, index) => (
                          <Cell key={`cell-${index}`} fill={entry.color} />
                        ))}
                      </Pie>
                      <Tooltip
                        contentStyle={{
                          backgroundColor: "#0f172a",
                          borderColor: "#1e293b",
                          borderRadius: "8px",
                          fontSize: "12px",
                        }}
                      />
                    </PieChart>
                  </ResponsiveContainer>
                </WidgetErrorBoundary>
                ))}
              </div>

              {/* Legend */}
              <div className="w-full grid grid-cols-2 gap-2 text-xs pt-3 border-t border-navy-800">
                <div className="flex items-center gap-2">
                  <span className="w-2.5 h-2.5 rounded-full bg-red-500" />
                  <span className="text-slate-300">Critical ({stats?.severityBreakdown.critical ?? "—"})</span>
                </div>
                <div className="flex items-center gap-2">
                  <span className="w-2.5 h-2.5 rounded-full bg-orange-500" />
                  <span className="text-slate-300">High ({stats?.severityBreakdown.high ?? "—"})</span>
                </div>
                <div className="flex items-center gap-2">
                  <span className="w-2.5 h-2.5 rounded-full bg-amber-500" />
                  <span className="text-slate-300">Medium ({stats?.severityBreakdown.medium ?? "—"})</span>
                </div>
                <div className="flex items-center gap-2">
                  <span className="w-2.5 h-2.5 rounded-full bg-cyan-500" />
                  <span className="text-slate-300">Low ({stats?.severityBreakdown.low ?? "—"})</span>
                </div>
                <div className="flex items-center gap-2">
                  <span className="w-2.5 h-2.5 rounded-full bg-slate-400" />
                  <span className="text-slate-300">Info ({stats?.severityBreakdown.info ?? "—"})</span>
                </div>
              </div>
            </CardContent>
          </Card>
        </div>

        {/* Sonar Quality Gate & SAST Posture Widget */}
        <RecordedCodeQualityBanner stats={stats} />

        {/* Recent Scan Jobs Table (Figma Row 3) */}
        <RecentScansTable recentScans={recentScans} isLoading={loading} unavailable={!stats && !loading} />
      </div>

      {/* New Scan Modal */}
      <LaunchAuditModal
        isOpen={isScanModalOpen}
        onClose={() => {
          setIsScanModalOpen(false);
          setScanModalError(null);
        }}
        onSubmit={handleLaunchScan}
        scanModalError={scanModalError}
        targets={targets}
        selectedTargetId={selectedTargetId}
        onSelectTarget={(val) => {
          setSelectedTargetId(val);
          setCustomUrl("");
        }}
        customUrl={customUrl}
        onCustomUrlChange={setCustomUrl}
        selectedProfile={selectedProfile}
        onSelectProfile={setSelectedProfile}
        isScanning={isScanning}
      />
    </div>
  );
}

function RecordedCodeQualityBanner({ stats }: { stats: DashboardStatsDto | null }) {
  const cq = stats?.codeQuality;
  const hasAudits = Boolean(cq && cq.totalAudits > 0);
  const gateInfo = getQualityGateStatusInfo(cq);

  return (
    <Card className="bg-gradient-to-r from-navy-900 via-navy-900 to-navy-950 border-navy-800">
      <CardContent className="p-5 flex flex-col md:flex-row items-start md:items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <div className="p-3 rounded-xl bg-brand-500/10 border border-brand-500/20 text-brand-400 shrink-0">
            <Code2 className="w-6 h-6" />
          </div>
          <div>
            <div className="flex items-center gap-2 flex-wrap">
              <span className="text-xs font-semibold text-slate-400 uppercase tracking-wider">
                Recorded code analysis
              </span>
              <InfoTooltip glossaryKey="sast" />
              <Badge variant="primary">Local analysis records</Badge>
              {hasAudits && cq && cq.overallGateStatus === "NOT_CONFIGURED" && <Badge variant="neutral">Gate evidence incomplete</Badge>}
              {hasAudits && cq && cq.overallGateStatus !== "NOT_CONFIGURED" && (
                <Badge variant={cq.overallGateStatus === "PASSED" ? "success" : "danger"}>
                  Gate: {cq.overallGateStatus}
                </Badge>
              )}
            </div>
            <h3 className="text-base font-bold text-white mt-0.5">
              Code quality and finding review
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              {hasAudits && cq ? (
                <>
                  Recorded <span className="text-slate-200 font-semibold">{cq.totalLinesOfCode.toLocaleString()} LOC</span> across{" "}
                  <span className="text-slate-200 font-semibold">{cq.totalAudits} analyses</span>. Reported{" "}
                  <span className="text-red-400 font-semibold">{cq.totalVulnerabilities} finding matches</span>,{" "}
                  <span className="text-orange-400 font-semibold">{cq.totalBugs} bugs</span>, and{" "}
                  <span className="text-brand-400 font-semibold">
                    {Math.round(cq.totalTechnicalDebtMinutes / 60)}h estimated debt
                  </span>.
                </>
              ) : (
                "Run local code analysis or inspect supplied Sonar evidence. No continuous assessment is implied."
              )}
            </p>
          </div>
        </div>

        <div className="flex items-center gap-3 shrink-0 flex-wrap">
          <div className="text-right hidden sm:block">
            <div className="text-xs text-slate-400">Recorded gate status</div>
            <div className={`text-xs font-mono font-bold ${gateInfo.textColor}`}>
              {gateInfo.text}
            </div>
          </div>
          <Link
            href="/dashboard/code-analysis"
            className="inline-flex items-center justify-center gap-1.5 min-h-[44px] sm:min-h-9 px-3 py-1.5 text-xs font-medium rounded-lg bg-brand-600 hover:bg-brand-500 text-white shadow-lg shadow-brand-600/20 transition-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-500/40"
          >
            <span>Launch SAST Workspace</span>
            <ArrowUpRight className="w-3.5 h-3.5" />
          </Link>
        </div>
      </CardContent>
    </Card>
  );
}

function PostureTrendCard({ stats, loading }: { stats: DashboardStatsDto | null; loading: boolean }) {
  return (
    <Card className="lg:col-span-2">
      <CardHeader>
        <div>
          <CardTitle>Security Posture Trends</CardTitle>
          <p className="text-xs text-slate-400 mt-0.5">Finding-derived estimates; not historical measured scores</p>
        </div>
        <Badge variant="INFO">30 Days</Badge>
      </CardHeader>
      <CardContent className="p-5">
        <div className="h-64 w-full flex items-center justify-center">
          {!stats && <p className="text-xs text-slate-400">{loading ? "Loading records…" : "Records unavailable"}</p>}
          {stats && stats.postureTrends.length === 0 && (
            <p className="text-xs text-slate-400">No complete recorded posture is available for this scope.</p>
          )}
          {stats && stats.postureTrends.length > 0 && (
            <WidgetErrorBoundary title="Posture Trend Chart">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={stats.postureTrends} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                  <defs>
                    <linearGradient id="scoreGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#3b82f6" stopOpacity={0.4} />
                      <stop offset="95%" stopColor="#3b82f6" stopOpacity={0.0} />
                    </linearGradient>
                  </defs>
                  <XAxis dataKey="date" stroke="#64748b" fontSize={11} tickLine={false} />
                  <YAxis domain={[50, 100]} stroke="#64748b" fontSize={11} tickLine={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#0f172a",
                      borderColor: "#1e293b",
                      borderRadius: "8px",
                      fontSize: "12px",
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="score"
                    name="Security Score"
                    stroke="#3b82f6"
                    strokeWidth={2}
                    fillOpacity={1}
                    fill="url(#scoreGrad)"
                  />
                </AreaChart>
              </ResponsiveContainer>
            </WidgetErrorBoundary>
          )}
        </div>
      </CardContent>
    </Card>
  );
}

interface LaunchAuditModalProps {
  isOpen: boolean;
  onClose: () => void;
  onSubmit: (e: React.FormEvent) => Promise<void>;
  scanModalError: string | null;
  targets: TargetDto[];
  selectedTargetId: string;
  onSelectTarget: (targetId: string) => void;
  customUrl: string;
  onCustomUrlChange: (url: string) => void;
  selectedProfile: ScanProfile;
  onSelectProfile: (profile: ScanProfile) => void;
  isScanning: boolean;
}

const AUDIT_PROFILES: Array<{ id: ScanProfile; label: string; description: string }> = [
  { id: "OWASP_TOP_10", label: "OWASP Top 10", description: "Injection & misconfigurations" },
  { id: "FAST_RECON", label: "Fast Recon", description: "Headers & TLS inspection" },
  { id: "FULL_DAST", label: "Full DAST Suite", description: "Deep perimeter & secret audits" },
  { id: "SSL_AUDIT", label: "SSL / TLS Audit", description: "Ciphers & downgrade protection" },
];

function LaunchAuditModal({
  isOpen,
  onClose,
  onSubmit,
  scanModalError,
  targets,
  selectedTargetId,
  onSelectTarget,
  customUrl,
  onCustomUrlChange,
  selectedProfile,
  onSelectProfile,
  isScanning,
}: LaunchAuditModalProps) {
  return (
    <Modal
      isOpen={isOpen}
      onClose={onClose}
      title="Run security simulation"
      description="Select a target or enter a new URL for a sample-only simulation."
    >
      <form onSubmit={onSubmit} className="space-y-4">
        {scanModalError && (
          <div role="alert" className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300">
            {scanModalError}
          </div>
        )}
        <div className="space-y-1.5">
          <label htmlFor="overview-scan-target" className="text-xs font-medium text-slate-300">Monitored Target</label>
          <select
            id="overview-scan-target"
            value={selectedTargetId}
            onChange={(e) => onSelectTarget(e.target.value)}
            className="w-full h-10 px-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white focus:outline-none focus:border-brand-500"
          >
            {selectedTargetId && !targets.some((t) => t.id === selectedTargetId) && (
              <option value={selectedTargetId}>Selected target unavailable</option>
            )}
            {targets.map((t) => (
              <option key={t.id} value={t.id}>
                {t.name} ({t.url})
              </option>
            ))}
            <option value="">Custom Endpoint URL...</option>
          </select>
        </div>

        {!selectedTargetId && (
          <div className="space-y-1.5">
            <label htmlFor="overview-scan-url" className="text-xs font-medium text-slate-300">Custom Target URL</label>
            <input
              id="overview-scan-url"
              type="url"
              required
              value={customUrl}
              onChange={(e) => onCustomUrlChange(e.target.value)}
              placeholder="https://example.com"
              className="w-full h-10 px-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-brand-500"
            />
          </div>
        )}

        <div className="space-y-1.5">
          <p id="overview-simulation-profile" className="text-xs font-medium text-slate-300">Sample profile</p>
          <div role="group" aria-labelledby="overview-simulation-profile" className="grid grid-cols-2 gap-2 text-xs">
            {AUDIT_PROFILES.map((profile) => (
              <button
                key={profile.id}
                type="button"
                onClick={() => onSelectProfile(profile.id)}
                aria-pressed={selectedProfile === profile.id}
                className={`p-3 rounded-lg border text-left transition-all ${
                  selectedProfile === profile.id
                    ? "bg-brand-600/10 border-brand-500 text-white font-semibold"
                    : "bg-navy-950 border-navy-800 text-slate-400 hover:text-white"
                }`}
              >
                <div>{profile.label}</div>
                <div className="text-[10px] text-slate-400 font-normal mt-0.5">{profile.description}</div>
              </button>
            ))}
          </div>
        </div>

        <div className="rounded-lg border border-navy-700 bg-navy-950 p-3 text-xs space-y-1">
          <p className="font-semibold text-white">Simulation mode</p>
          <p className="text-slate-400">Sample only — no target probes or posture changes. Live network audits are paused pending authorization and network isolation.</p>
        </div>

        <div className="pt-2 flex items-center justify-end gap-2">
          <Button type="button" variant="ghost" size="sm" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" variant="primary" size="sm" isLoading={isScanning}>
            Start simulation
          </Button>
        </div>
      </form>
    </Modal>
  );
}
