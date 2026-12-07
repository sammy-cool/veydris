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
import { useCurrentUser } from "@/hooks/useCurrentUser";
import { isOperatorOrAdmin, ROLE_CAPABILITIES } from "@/config/rbac";
import { subscribeWorkspaceEvents } from "@/lib/events/subscribeWorkspaceEvents";

function getQualityGateStatusInfo(codeQuality: DashboardStatsDto["codeQuality"]) {
  if (!codeQuality || codeQuality.totalAudits === 0) {
    return {
      textColor: "text-brand-400",
      text: "Awaiting SAST Scans",
    };
  }
  return {
    textColor: codeQuality.overallGateStatus === "PASSED" ? "text-emerald-400" : "text-red-400",
    text: `${codeQuality.overallGateStatus} (${codeQuality.qualityGatePassRate}% Pass Rate)`,
  };
}

export default function DashboardOverviewPage() {
  const sessionUser = useCurrentUser();
  const canOperate = isOperatorOrAdmin(sessionUser.role);
  const roleSpec = ROLE_CAPABILITIES[sessionUser.role];

  const [stats, setStats] = useState<DashboardStatsDto | null>(null);
  const [recentScans, setRecentScans] = useState<ScanJobDto[]>([]);
  const [targets, setTargets] = useState<TargetDto[]>([]);
  const [targetsLoaded, setTargetsLoaded] = useState(false);
  const [scopeTargetId, setScopeTargetId] = useState<string>("ALL");
  const [dashboardError, setDashboardError] = useState<string | null>(null);

  // New Scan Modal State
  const [isScanModalOpen, setIsScanModalOpen] = useState(false);
  const [selectedTargetId, setSelectedTargetId] = useState("");
  const [customUrl, setCustomUrl] = useState("");
  const [selectedProfile, setSelectedProfile] = useState<ScanProfile>("OWASP_TOP_10");
  const [isLiveProbe, setIsLiveProbe] = useState(true);
  const [isScanning, setIsScanning] = useState(false);
  const [scanModalError, setScanModalError] = useState<string | null>(null);

  // Instant Onboarding Quick Scan State
  const [quickUrl, setQuickUrl] = useState("");
  const [isQuickScanning, setIsQuickScanning] = useState(false);
  const [quickError, setQuickError] = useState<string | null>(null);
  const fetchAbortRef = useRef<AbortController | null>(null);
  const scopeTargetRef = useRef<string>("ALL");
  scopeTargetRef.current = scopeTargetId;

  const fetchDashboardData = async (explicitScopeId?: string) => {
    const activeScope = explicitScopeId ?? scopeTargetRef.current;
    if (fetchAbortRef.current) fetchAbortRef.current.abort();
    const controller = new AbortController();
    fetchAbortRef.current = controller;
    setDashboardError(null);
    const statsUrl =
      activeScope && activeScope !== "ALL"
        ? `/api/stats?targetId=${encodeURIComponent(activeScope)}`
        : "/api/stats";
    try {
      const [statsRes, targetsRes] = await Promise.all([
        fetch(statsUrl, { signal: controller.signal }),
        fetch("/api/targets", { signal: controller.signal }),
      ]);
      if (statsRes.status === 401 || targetsRes.status === 401) {
        window.location.assign("/login");
        return;
      }
      const statsData = await statsRes.json().catch(() => null);
      const targetsData = await targetsRes.json().catch(() => null);

      if (!statsRes.ok || !targetsRes.ok) {
        setDashboardError(
          statsData?.error || targetsData?.error || "Unable to load live dashboard telemetry."
        );
      }

      if (statsRes.ok && statsData && !statsData.error) {
        setStats(statsData);
        setRecentScans(Array.isArray(statsData.recentScans) ? statsData.recentScans : []);
      }
      if (targetsRes.ok) {
        const safeTargets = Array.isArray(targetsData) ? targetsData : [];
        setTargets(safeTargets);
        setTargetsLoaded(true);
        if (safeTargets.length > 0) {
          setSelectedTargetId((prev) => prev || safeTargets[0].id);
        }
      }
    } catch (err) {
      if (err instanceof Error && err.name === "AbortError") return;
      setDashboardError("Network error while loading security telemetry.");
    }
  };

  const handleQuickInstantScan = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = quickUrl.trim();
    if (!trimmed) return;
    setIsQuickScanning(true);
    setQuickError(null);
    try {
      const res = await fetch("/api/scans?wait=true", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          targetUrl: trimmed,
          profile: "OWASP_TOP_10",
          mockMode: false,
        }),
      });
      const data = await res.json().catch(() => null);
      if (!res.ok) {
        setQuickError(data?.error || "Quick security scan failed.");
        return;
      }
      setQuickUrl("");
      await fetchDashboardData();
    } catch (err) {
      setQuickError(err instanceof Error ? err.message : "Failed to run quick scan");
    } finally {
      setIsQuickScanning(false);
    }
  };

  useEffect(() => {
    fetchDashboardData();
    const unsubscribe = subscribeWorkspaceEvents(() => {
      void fetchDashboardData();
    });

    return () => {
      unsubscribe();
      if (fetchAbortRef.current) fetchAbortRef.current.abort();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleLaunchScan = async (e: React.FormEvent) => {
    e.preventDefault();
    setIsScanning(true);
    setScanModalError(null);
    const trimmedCustom = customUrl.trim();
    try {
      const res = await fetch("/api/scans", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          targetId: selectedTargetId || undefined,
          targetUrl: !selectedTargetId ? trimmedCustom : undefined,
          profile: selectedProfile,
          mockMode: !isLiveProbe,
        }),
      });
      const data = await res.json().catch(() => null);
      if (!res.ok) {
        setScanModalError(data?.error || `Failed to launch scan (HTTP ${res.status}).`);
        return;
      }
      setCustomUrl("");
      setIsScanModalOpen(false);
      await fetchDashboardData();
    } catch (err) {
      setScanModalError(err instanceof Error ? err.message : "Network error launching scan.");
    } finally {
      setIsScanning(false);
    }
  };

  const handleExportExecutiveBrief = async () => {
    setDashboardError(null);
    try {
      const res = await fetch("/api/reports?format=html");
      if (!res.ok) {
        const data = await res.json().catch(() => null);
        setDashboardError(data?.error || `Export failed (HTTP ${res.status}).`);
        return;
      }
      const html = await res.text();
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
      setDashboardError(err instanceof Error ? err.message : "Failed to export executive brief.");
    }
  };

  const pieData = stats
    ? [
        { name: "Critical", value: stats.severityBreakdown.critical, color: "#ef4444" },
        { name: "High", value: stats.severityBreakdown.high, color: "#f97316" },
        { name: "Medium", value: stats.severityBreakdown.medium, color: "#eab308" },
        { name: "Low", value: stats.severityBreakdown.low, color: "#06b6d4" },
      ]
    : [];

  let activeScopeLabel: string | undefined;
  if (stats?.scopedTarget) {
    activeScopeLabel = `${stats.scopedTarget.name} (${stats.scopedTarget.url})`;
  } else if (targets.length > 0) {
    activeScopeLabel = `All ${targets.length} Monitored Targets`;
  }

  return (
    <div className="flex flex-col min-h-screen">
      <TopHeader
        title="Security Operations Overview"
        description="Continuous attack surface telemetry and active vulnerability triage"
        glossaryKey="devsecops"
        onNewScanClick={canOperate ? () => setIsScanModalOpen(true) : undefined}
      />

      <div className="p-4 sm:p-6 space-y-6 flex-1">
        {dashboardError && (
          <div role="alert" className="p-3.5 rounded-xl bg-rose-950/40 border border-rose-500/30 text-xs text-rose-300 flex items-center justify-between gap-3">
            <span>{dashboardError}</span>
            <Button size="sm" variant="outline" onClick={() => fetchDashboardData()} className="shrink-0">
              Retry
            </Button>
          </div>
        )}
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

          <div className="flex flex-wrap items-center gap-2.5">
            {targets.length > 0 && (
              <div className="flex items-center gap-2">
                <label htmlFor="dashboard-scope-select" className="text-[11px] font-medium text-slate-400">
                  Target Scope:
                </label>
                <select
                  id="dashboard-scope-select"
                  value={scopeTargetId}
                  onChange={(e) => {
                    const nextScope = e.target.value;
                    setScopeTargetId(nextScope);
                    void fetchDashboardData(nextScope);
                  }}
                  className="h-9 px-2.5 rounded-lg bg-navy-900 border border-navy-700 text-xs text-white focus:outline-none focus:border-brand-500 max-w-[260px]"
                >
                  <option value="ALL">All Monitored Targets ({targets.length})</option>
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
              className="gap-1.5 text-xs border-navy-700 text-slate-200 hover:text-white"
            >
              <Download className="w-3.5 h-3.5 text-brand-400" />
              <span>Export Executive Brief</span>
            </Button>
          </div>
        </div>

        {/* Multi-Tenant Quickstart Onboarding Card */}
        {targetsLoaded && targets.length === 0 && !dashboardError && (
          <Card className="border border-brand-500/30 bg-gradient-to-r from-navy-900 via-navy-850 to-navy-900 p-6 sm:p-8 rounded-2xl shadow-xl">
            <div className="space-y-5">
              <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
                <div className="space-y-2 max-w-2xl">
                  <div className="flex items-center gap-2">
                    <Badge variant="INFO">Isolated Workspace Ready</Badge>
                    <span className="text-[11px] text-slate-400">
                      {sessionUser.workspaceName || "Your Workspace"} &bull; {sessionUser.plan || "FREE"} Plan
                    </span>
                  </div>
                  <h3 className="text-xl font-bold text-white tracking-tight">
                    Scan Your First App or API in 10 Seconds
                  </h3>
                  <p className="text-xs sm:text-sm text-slate-400 leading-relaxed">
                    Enter any public URL you own or operate to auto-register it in your private workspace and launch an immediate OWASP Top 10 &amp; TLS perimeter audit.
                  </p>
                </div>
                {canOperate && (
                  <Link
                    href="/dashboard/targets"
                    className="inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border border-navy-700 bg-navy-900 text-slate-200 hover:text-white hover:bg-navy-800 transition-colors shrink-0"
                  >
                    <Plus className="w-3.5 h-3.5 text-brand-400" />
                    <span>Manage Targets</span>
                  </Link>
                )}
              </div>

              {canOperate ? (
                <form onSubmit={handleQuickInstantScan} className="space-y-2">
                  <div className="flex flex-col sm:flex-row gap-2.5">
                    <input
                      type="url"
                      required
                      value={quickUrl}
                      onChange={(e) => setQuickUrl(e.target.value)}
                      placeholder="https://yourapp.com"
                      aria-label="Target URL for quick instant security scan"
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
                      <span>{isQuickScanning ? "Auditing Target..." : "Scan URL Now"}</span>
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
            </div>
          </Card>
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
                  <span className="text-xs font-medium text-slate-400">Monitored Targets</span>
                  <InfoTooltip glossaryKey="asm" />
                </div>
                <div className="text-2xl font-bold text-white">
                  {stats ? stats.totalTargets : "—"}
                </div>
                <div className="flex items-center gap-1 text-[11px] text-emerald-400">
                  <TrendingUp className="w-3 h-3" />
                  <span>
                    {stats && stats.totalTargets > 0
                      ? "Active perimeter telemetry"
                      : "Add target to start monitoring"}
                  </span>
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
                  <span className="text-xs font-medium text-slate-400">Active Vulnerabilities</span>
                  <InfoTooltip glossaryKey="dast" />
                </div>
                <div className="text-2xl font-bold text-white">
                  {stats ? stats.activeVulnerabilities : "—"}
                </div>
                <div className="flex items-center gap-1.5 text-[11px]">
                  <span className="text-red-400 font-semibold">{stats?.criticalVulnerabilities || 0} Critical</span>
                  <span className="text-slate-500">•</span>
                  <span className="text-orange-400 font-semibold">{stats?.highVulnerabilities || 0} High</span>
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
                <span className="text-xs font-medium text-slate-400">Remediated Findings</span>
                <div className="text-2xl font-bold text-white">
                  {stats ? stats.resolvedIssues : "—"}
                </div>
                <div className="text-[11px] text-brand-400 font-medium">
                  Verified with HTTP PoC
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
          <Card className="lg:col-span-2">
            <CardHeader>
              <div>
                <CardTitle>Security Posture Trends</CardTitle>
                <p className="text-xs text-slate-400 mt-0.5">30-day risk evolution and remediation progress</p>
              </div>
              <Badge variant="INFO">30 Days</Badge>
            </CardHeader>
            <CardContent className="p-5">
              <div className="h-64 w-full flex items-center justify-center">
                {!stats && (
                  <div className="h-full w-full rounded-lg bg-navy-950/60 border border-navy-850 animate-pulse" />
                )}
                {stats && stats.postureTrends.length === 0 && (
                  <p className="text-xs text-slate-400">Run your first scan to populate 30-day posture history.</p>
                )}
                {stats && stats.postureTrends.length > 0 && (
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
                )}
              </div>
            </CardContent>
          </Card>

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
                {pieData.reduce((sum, item) => sum + item.value, 0) === 0 ? (
                  <p className="text-xs text-slate-400">Zero active vulnerabilities recorded.</p>
                ) : (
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
                )}
              </div>

              {/* Legend */}
              <div className="w-full grid grid-cols-2 gap-2 text-xs pt-3 border-t border-navy-800">
                <div className="flex items-center gap-2">
                  <span className="w-2.5 h-2.5 rounded-full bg-red-500" />
                  <span className="text-slate-300">Critical ({stats?.severityBreakdown.critical || 0})</span>
                </div>
                <div className="flex items-center gap-2">
                  <span className="w-2.5 h-2.5 rounded-full bg-orange-500" />
                  <span className="text-slate-300">High ({stats?.severityBreakdown.high || 0})</span>
                </div>
                <div className="flex items-center gap-2">
                  <span className="w-2.5 h-2.5 rounded-full bg-amber-500" />
                  <span className="text-slate-300">Medium ({stats?.severityBreakdown.medium || 0})</span>
                </div>
                <div className="flex items-center gap-2">
                  <span className="w-2.5 h-2.5 rounded-full bg-cyan-500" />
                  <span className="text-slate-300">Low ({stats?.severityBreakdown.low || 0})</span>
                </div>
              </div>
            </CardContent>
          </Card>
        </div>

        {/* Sonar Quality Gate & SAST Posture Widget */}
        <Card className="bg-gradient-to-r from-navy-900 via-navy-900 to-navy-950 border-navy-800">
          <CardContent className="p-5 flex flex-col md:flex-row items-start md:items-center justify-between gap-4">
            <div className="flex items-center gap-3">
              <div className="p-3 rounded-xl bg-brand-500/10 border border-brand-500/20 text-brand-400 shrink-0">
                <Code2 className="w-6 h-6" />
              </div>
              <div>
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="text-xs font-semibold text-slate-400 uppercase tracking-wider">
                    Clean as You Code Posture
                  </span>
                  <InfoTooltip glossaryKey="sast" />
                  <Badge variant="primary">Sonar SAST Engine</Badge>
                  {stats?.codeQuality && stats.codeQuality.totalAudits > 0 && (
                    <Badge
                      variant={
                        stats.codeQuality.overallGateStatus === "PASSED"
                          ? "success"
                          : "danger"
                      }
                    >
                      Gate: {stats.codeQuality.overallGateStatus}
                    </Badge>
                  )}
                </div>
                <h3 className="text-base font-bold text-white mt-0.5">
                  Automated Code Quality &amp; Security Vulnerability Triage
                </h3>
                <p className="text-xs text-slate-400 mt-0.5">
                  {stats?.codeQuality && stats.codeQuality.totalAudits > 0 ? (
                    <>
                      Audited <span className="text-slate-200 font-semibold">{stats.codeQuality.totalLinesOfCode.toLocaleString()} LOC</span> across{" "}
                      <span className="text-slate-200 font-semibold">{stats.codeQuality.totalAudits} audits</span>. Found{" "}
                      <span className="text-red-400 font-semibold">{stats.codeQuality.totalVulnerabilities} SAST vulns</span>,{" "}
                      <span className="text-orange-400 font-semibold">{stats.codeQuality.totalBugs} bugs</span>, and{" "}
                      <span className="text-brand-400 font-semibold">
                        {Math.round(stats.codeQuality.totalTechnicalDebtMinutes / 60)}h tech debt
                      </span>.
                    </>
                  ) : (
                    "Continuously audits static codebases, detects SQLi/SSRF/CORS vectors, and measures technical debt."
                  )}
                </p>
              </div>
            </div>

            <div className="flex items-center gap-3 shrink-0 flex-wrap">
              <div className="text-right hidden sm:block">
                <div className="text-xs text-slate-400">Quality Gate Standard</div>
                <div
                  className={`text-xs font-mono font-bold ${
                    getQualityGateStatusInfo(stats?.codeQuality).textColor
                  }`}
                >
                  {getQualityGateStatusInfo(stats?.codeQuality).text}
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

        {/* Recent Scan Jobs Table (Figma Row 3) */}
        <RecentScansTable recentScans={recentScans} />
      </div>

      {/* New Scan Modal */}
      <Modal
        isOpen={isScanModalOpen}
        onClose={() => {
          setIsScanModalOpen(false);
          setScanModalError(null);
        }}
        title="Execute Security Audit"
        description="Select a monitored target or enter a new URL for automated vulnerability probing."
      >
        <form onSubmit={handleLaunchScan} className="space-y-4">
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
              onChange={(e) => {
                setSelectedTargetId(e.target.value);
                setCustomUrl("");
              }}
              className="w-full h-10 px-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white focus:outline-none focus:border-brand-500"
            >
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
                onChange={(e) => setCustomUrl(e.target.value)}
                placeholder="https://example.com"
                className="w-full h-10 px-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-brand-500"
              />
            </div>
          )}

          <div className="space-y-1.5">
            <label className="text-xs font-medium text-slate-300">Scan Profile Policy</label>
            <div className="grid grid-cols-2 gap-2 text-xs">
              <button
                type="button"
                onClick={() => setSelectedProfile("OWASP_TOP_10")}
                className={`p-3 rounded-lg border text-left transition-all ${
                  selectedProfile === "OWASP_TOP_10"
                    ? "bg-brand-600/10 border-brand-500 text-white font-semibold"
                    : "bg-navy-950 border-navy-800 text-slate-400 hover:text-white"
                }`}
              >
                <div>OWASP Top 10</div>
                <div className="text-[10px] text-slate-400 font-normal mt-0.5">Injection & misconfigurations</div>
              </button>
              <button
                type="button"
                onClick={() => setSelectedProfile("FAST_RECON")}
                className={`p-3 rounded-lg border text-left transition-all ${
                  selectedProfile === "FAST_RECON"
                    ? "bg-brand-600/10 border-brand-500 text-white font-semibold"
                    : "bg-navy-950 border-navy-800 text-slate-400 hover:text-white"
                }`}
              >
                <div>Fast Recon</div>
                <div className="text-[10px] text-slate-400 font-normal mt-0.5">Headers & TLS inspection</div>
              </button>
              <button
                type="button"
                onClick={() => setSelectedProfile("FULL_DAST")}
                className={`p-3 rounded-lg border text-left transition-all ${
                  selectedProfile === "FULL_DAST"
                    ? "bg-brand-600/10 border-brand-500 text-white font-semibold"
                    : "bg-navy-950 border-navy-800 text-slate-400 hover:text-white"
                }`}
              >
                <div>Full DAST Suite</div>
                <div className="text-[10px] text-slate-400 font-normal mt-0.5">Deep perimeter & secret audits</div>
              </button>
              <button
                type="button"
                onClick={() => setSelectedProfile("SSL_AUDIT")}
                className={`p-3 rounded-lg border text-left transition-all ${
                  selectedProfile === "SSL_AUDIT"
                    ? "bg-brand-600/10 border-brand-500 text-white font-semibold"
                    : "bg-navy-950 border-navy-800 text-slate-400 hover:text-white"
                }`}
              >
                <div>SSL / TLS Audit</div>
                <div className="text-[10px] text-slate-400 font-normal mt-0.5">Ciphers & downgrade protection</div>
              </button>
            </div>
          </div>

          <div className="space-y-1.5">
            <label className="text-xs font-medium text-slate-300">Execution Mode</label>
            <div className="grid grid-cols-2 gap-2 text-xs">
              <button
                type="button"
                onClick={() => setIsLiveProbe(false)}
                className={`p-2.5 rounded-lg border text-left transition-all ${
                  !isLiveProbe
                    ? "bg-brand-600/10 border-brand-500 text-white font-semibold"
                    : "bg-navy-950 border-navy-800 text-slate-400 hover:text-white"
                }`}
              >
                <div>Simulation Mode</div>
                <div className="text-[10px] text-slate-400 font-normal">Fast calibrated heuristics</div>
              </button>
              <button
                type="button"
                onClick={() => setIsLiveProbe(true)}
                className={`p-2.5 rounded-lg border text-left transition-all ${
                  isLiveProbe
                    ? "bg-emerald-500/10 border-emerald-500 text-emerald-300 font-semibold"
                    : "bg-navy-950 border-navy-800 text-slate-400 hover:text-white"
                }`}
              >
                <div>Live Network Audit</div>
                <div className="text-[10px] text-slate-400 font-normal">Real HTTP probes to host</div>
              </button>
            </div>
          </div>

          <div className="pt-2 flex items-center justify-end gap-2">
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={() => setIsScanModalOpen(false)}
            >
              Cancel
            </Button>
            <Button type="submit" variant="primary" size="sm" isLoading={isScanning}>
              Launch Security Audit
            </Button>
          </div>
        </form>
      </Modal>
    </div>
  );
}
