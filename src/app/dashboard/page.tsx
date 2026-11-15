"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import {
  Globe,
  ShieldAlert,
  ShieldCheck,
  CheckCircle2,
  TrendingUp,
  ArrowUpRight,
  Code2,
  Plus,
  Sparkles,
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
import { DashboardStatsDto, ScanJobDto, TargetDto, ScanProfile } from "@/types";
import { formatDuration, formatDate } from "@/lib/utils";
import { getScoreGrade } from "@/lib/domain/calculator";

interface ThreatPosture {
  bannerClass: string;
  badgeClass: string;
  code: string;
  title: string;
  tagClass: string;
  description: string;
  actionHref?: string;
  actionText?: string;
}

function computeThreatPosture(stats: DashboardStatsDto): ThreatPosture {
  if (stats.criticalVulnerabilities > 0) {
    return {
      bannerClass: "bg-red-950/40 border-red-500/40 shadow-lg shadow-red-950/20",
      badgeClass: "bg-red-600 text-white border-red-400 animate-pulse shadow-md shadow-red-500/30",
      code: "DEF-1",
      title: "DEFCON 1 (Critical Emergency)",
      tagClass: "bg-red-500/20 text-red-300 border border-red-500/30",
      description: `${stats.criticalVulnerabilities} Critical security vulnerabilities detected. Immediate triage and remediation required.`,
      actionHref: "/dashboard/vulnerabilities?severity=CRITICAL",
      actionText: `Triage Criticals (${stats.criticalVulnerabilities})`,
    };
  }
  if (stats.highVulnerabilities > 0) {
    return {
      bannerClass: "bg-orange-950/40 border-orange-500/40 shadow-lg shadow-orange-950/20",
      badgeClass: "bg-orange-600 text-white border-orange-400 shadow-md shadow-orange-500/30",
      code: "DEF-2",
      title: "DEFCON 2 (Elevated Threat Level)",
      tagClass: "bg-orange-500/20 text-orange-300 border border-orange-500/30",
      description: `${stats.highVulnerabilities} High severity findings flagged across monitored targets. Patching recommended.`,
      actionHref: "/dashboard/vulnerabilities?severity=HIGH",
      actionText: "Review High Risks",
    };
  }
  if (stats.mediumVulnerabilities > 0) {
    return {
      bannerClass: "bg-amber-950/40 border-amber-500/40",
      badgeClass: "bg-amber-600 text-white border-amber-400",
      code: "DEF-3",
      title: "DEFCON 3 (Guarded Risk Level)",
      tagClass: "bg-emerald-500/20 text-emerald-300 border border-emerald-500/30",
      description: `${stats.mediumVulnerabilities} Medium severity findings flagged. Domain posture remains guarded.`,
    };
  }
  return {
    bannerClass: "bg-emerald-950/30 border-emerald-500/30",
    badgeClass: "bg-emerald-600 text-white border-emerald-400",
    code: "DEF-5",
    title: "DEFCON 5 (Hardened & Secure)",
    tagClass: "bg-emerald-500/20 text-emerald-300 border border-emerald-500/30",
    description: "All registered assets pass perimeter security standards. No active high-risk vulnerabilities.",
  };
}

function DefconThreatBanner({
  stats,
  onRunAuditClick,
}: {
  stats: DashboardStatsDto;
  onRunAuditClick: () => void;
}) {
  const posture = computeThreatPosture(stats);

  return (
    <div className={`p-4 rounded-xl border flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 transition-all ${posture.bannerClass}`}>
      <div className="flex items-center gap-3.5">
        <div className={`w-10 h-10 rounded-lg flex items-center justify-center font-mono font-black text-sm shrink-0 border ${posture.badgeClass}`}>
          {posture.code}
        </div>
        <div className="space-y-0.5">
          <div className="flex items-center gap-2">
            <span className="text-xs font-bold uppercase tracking-wider text-white">
              SOC Threat Posture: {posture.title}
            </span>
            <span className={`text-[10px] font-semibold px-2 py-0.5 rounded-full ${posture.tagClass}`}>
              Active Heuristics
            </span>
          </div>
          <p className="text-xs text-slate-300">
            {posture.description}
          </p>
        </div>
      </div>

      <div className="shrink-0 flex items-center gap-2">
        {posture.actionHref && posture.actionText ? (
          <Link href={posture.actionHref}>
            <Button size="sm" variant={stats.criticalVulnerabilities > 0 ? "danger" : "secondary"} className="text-xs gap-1.5 whitespace-nowrap">
              <ShieldAlert className="w-3.5 h-3.5" />
              {posture.actionText}
            </Button>
          </Link>
        ) : (
          <Button
            size="sm"
            variant="outline"
            onClick={onRunAuditClick}
            className="text-xs gap-1.5 whitespace-nowrap"
          >
            <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
            Run Audit
          </Button>
        )}
      </div>
    </div>
  );
}

function getPostureScoreColor(score: number): string {
  if (score >= 90) return "text-emerald-400";
  if (score >= 80) return "text-blue-400";
  if (score >= 70) return "text-amber-400";
  if (score >= 60) return "text-orange-400";
  return "text-red-400";
}

function getPostureIconBoxClass(score: number): string {
  if (score >= 90) return "bg-emerald-500/10 border-emerald-500/20 text-emerald-400";
  if (score >= 80) return "bg-blue-500/10 border-blue-500/20 text-blue-400";
  if (score >= 70) return "bg-amber-500/10 border-amber-500/20 text-amber-400";
  if (score >= 60) return "bg-orange-500/10 border-orange-500/20 text-orange-400";
  return "bg-red-500/10 border-red-500/20 text-red-400";
}

function getPostureGradeLabel(score: number): string {
  const grade = getScoreGrade(score);
  const labels: Record<string, string> = {
    A: "Grade A • Low Enterprise Exposure",
    B: "Grade B • Moderate Security Exposure",
    C: "Grade C • Elevated Vulnerability Risk",
    D: "Grade D • High Attack Surface Risk",
    F: "Grade F • Critical Security Exposure",
  };
  return labels[grade] ?? labels.F;
}

function PostureMetricCard({ stats }: { stats: DashboardStatsDto | null }) {
  const score = stats?.securityPostureScore ?? 100;
  const scoreColor = getPostureScoreColor(score);
  const iconBoxClass = getPostureIconBoxClass(score);
  const gradeLabel = stats ? getPostureGradeLabel(stats.securityPostureScore) : "Calculating Posture...";

  return (
    <Card>
      <CardContent className="p-5 flex items-center justify-between">
        <div className="space-y-1">
          <span className="text-xs font-medium text-slate-400">Security Posture Score</span>
          <div className={`text-2xl font-bold flex items-baseline gap-1.5 ${scoreColor}`}>
            {stats ? stats.securityPostureScore : "—"}
            <span className="text-xs text-slate-400 font-normal">/ 100</span>
          </div>
          <div className={`text-[11px] font-medium ${scoreColor}`}>
            {gradeLabel}
          </div>
        </div>
        <div className={`w-10 h-10 rounded-lg flex items-center justify-center border ${iconBoxClass}`}>
          <ShieldCheck className="w-5 h-5" />
        </div>
      </CardContent>
    </Card>
  );
}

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

function RecentScansTable({ recentScans }: { recentScans: ScanJobDto[] }) {
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>Recent Scan Audits &amp; Telemetry</CardTitle>
          <p className="text-xs text-slate-400 mt-0.5">Execution logs from continuous heuristic probes</p>
        </div>
        <Link href="/dashboard/scans">
          <Button variant="ghost" size="sm" className="text-xs text-brand-400 hover:text-brand-300">
            View All Scans
            <ArrowUpRight className="w-3.5 h-3.5 ml-1" />
          </Button>
        </Link>
      </CardHeader>
      <CardContent className="p-0 overflow-x-auto">
        <table className="w-full text-left text-xs text-slate-300">
          <thead className="bg-navy-950 text-slate-400 border-b border-navy-800 uppercase tracking-wider text-[10px]">
            <tr>
              <th className="py-3 px-5">Target Domain</th>
              <th className="py-3 px-5">Scan Profile</th>
              <th className="py-3 px-5">Execution Status</th>
              <th className="py-3 px-5">Findings</th>
              <th className="py-3 px-5">Duration</th>
              <th className="py-3 px-5">Completed At</th>
              <th className="py-3 px-5 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-navy-800">
            {recentScans.length === 0 ? (
              <tr>
                <td colSpan={7} className="py-8 text-center text-slate-500">
                  No scans executed yet. Click &quot;New Scan&quot; to initiate audit.
                </td>
              </tr>
            ) : (
              recentScans.map((scan) => (
                <tr key={scan.id} className="hover:bg-navy-850/50 transition-colors">
                  <td className="py-3.5 px-5 font-medium text-white flex items-center gap-2">
                    <Globe className="w-3.5 h-3.5 text-brand-400" />
                    <span>{scan.targetName}</span>
                  </td>
                  <td className="py-3.5 px-5 font-mono text-slate-400">
                    {scan.profile}
                  </td>
                  <td className="py-3.5 px-5">
                    <Badge variant={scan.status === "COMPLETED" ? "success" : "warning"}>
                      {scan.status}
                    </Badge>
                  </td>
                  <td className="py-3.5 px-5">
                    <span className="font-semibold text-white">{scan.findingsCount}</span> findings
                  </td>
                  <td className="py-3.5 px-5 font-mono text-slate-400">
                    {formatDuration(scan.durationSec)}
                  </td>
                  <td className="py-3.5 px-5 text-slate-400">
                    {formatDate(scan.completedAt || scan.createdAt)}
                  </td>
                  <td className="py-3.5 px-5 text-right">
                    <Link href={`/dashboard/vulnerabilities?targetId=${scan.targetId}`}>
                      <Button size="sm" variant="outline" className="h-7 text-[11px] px-2.5">
                        Triage Findings
                      </Button>
                    </Link>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </CardContent>
    </Card>
  );
}

export default function DashboardOverviewPage() {
  const [stats, setStats] = useState<DashboardStatsDto | null>(null);
  const [recentScans, setRecentScans] = useState<ScanJobDto[]>([]);
  const [targets, setTargets] = useState<TargetDto[]>([]);

  // New Scan Modal State
  const [isScanModalOpen, setIsScanModalOpen] = useState(false);
  const [selectedTargetId, setSelectedTargetId] = useState("");
  const [customUrl, setCustomUrl] = useState("");
  const [selectedProfile, setSelectedProfile] = useState<ScanProfile>("OWASP_TOP_10");
  const [isLiveProbe, setIsLiveProbe] = useState(true);
  const [isScanning, setIsScanning] = useState(false);

  // Demo Sandbox Modal State
  const [isDemoModalOpen, setIsDemoModalOpen] = useState(false);
  const [isDemoLoading, setIsDemoLoading] = useState(false);

  const fetchDashboardData = async () => {
    try {
      const [statsRes, targetsRes] = await Promise.all([
        fetch("/api/stats"),
        fetch("/api/targets"),
      ]);
      const statsData = statsRes.ok ? await statsRes.json() : null;
      const targetsData = targetsRes.ok ? await targetsRes.json() : [];

      if (statsData && !statsData.error) {
        setStats(statsData);
        setRecentScans(Array.isArray(statsData.recentScans) ? statsData.recentScans : []);
      }
      const safeTargets = Array.isArray(targetsData) ? targetsData : [];
      setTargets(safeTargets);
      if (safeTargets.length > 0 && !selectedTargetId) {
        setSelectedTargetId(safeTargets[0].id);
      }
    } catch (err) {
      console.error("Failed to load dashboard data", err);
    }
  };

  const handleLoadDemoData = async () => {
    setIsDemoLoading(true);
    try {
      const res = await fetch("/api/seed", { method: "POST" });
      if (res.ok) {
        await fetchDashboardData();
        setIsDemoModalOpen(false);
      }
    } catch (err) {
      console.error("Failed to load demo sandbox data", err);
    } finally {
      setIsDemoLoading(false);
    }
  };

  useEffect(() => {
    fetchDashboardData();

    let eventSource: EventSource | null = null;
    try {
      eventSource = new EventSource("/api/events");
      eventSource.onmessage = (event) => {
        try {
          const parsed = JSON.parse(event.data);
          if (["SCAN_PROGRESS", "TARGET_UPDATED", "VULN_STATUS_CHANGED"].includes(parsed.type)) {
            fetchDashboardData();
          }
        } catch {}
      };
    } catch {}

    return () => {
      if (eventSource) eventSource.close();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleLaunchScan = async (e: React.FormEvent) => {
    e.preventDefault();
    setIsScanning(true);
    try {
      const res = await fetch("/api/scans", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          targetId: selectedTargetId || undefined,
          targetUrl: !selectedTargetId ? customUrl : undefined,
          profile: selectedProfile,
          mockMode: !isLiveProbe,
        }),
      });
      if (res.ok) {
        setIsScanModalOpen(false);
        await fetchDashboardData();
      }
    } catch (err) {
      console.error("Error executing scan", err);
    } finally {
      setIsScanning(false);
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

  return (
    <div className="flex flex-col min-h-screen">
      <TopHeader
        title="Security Operations Overview"
        description="Continuous attack surface telemetry and active vulnerability triage"
        onNewScanClick={() => setIsScanModalOpen(true)}
      />

      <div className="p-6 space-y-6 flex-1">
        {/* Zero-Trust Pristine State Onboarding Card */}
        {targets.length === 0 && (
          <Card className="border border-brand-500/30 bg-gradient-to-r from-navy-900 via-navy-850 to-navy-900 p-6 sm:p-8 rounded-2xl shadow-xl">
            <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-6">
              <div className="space-y-2 max-w-xl">
                <div className="flex items-center gap-2">
                  <Badge variant="INFO">Pristine Zero-Trust State</Badge>
                  <span className="text-[11px] text-slate-400">Production Hardened</span>
                </div>
                <h3 className="text-xl font-bold text-white tracking-tight">
                  Welcome to Veydris Security Center
                </h3>
                <p className="text-xs sm:text-sm text-slate-400 leading-relaxed">
                  Your deployment is in an authentic, unpolluted state with zero targets under surveillance. Add your production domain or API gateway to begin autonomous vulnerability triage and CVSS threat intelligence.
                </p>
              </div>
              <div className="flex flex-wrap sm:flex-col gap-2.5 w-full sm:w-auto flex-shrink-0">
                <Link href="/dashboard/targets">
                  <Button variant="primary" size="sm" className="w-full gap-2">
                    <Plus className="w-3.5 h-3.5" />
                    Add Monitored Target
                  </Button>
                </Link>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => setIsDemoModalOpen(true)}
                  className="w-full gap-1.5 text-slate-300 hover:text-white"
                >
                  <Sparkles className="w-3.5 h-3.5 text-amber-400" />
                  Load Demo Sandbox (Optional)
                </Button>
              </div>
            </div>
          </Card>
        )}

        {/* Real-Time SOC Threat Level Banner (DEFCON Posture) */}
        {stats && targets.length > 0 && (
          <DefconThreatBanner
            stats={stats}
            onRunAuditClick={() => setIsScanModalOpen(true)}
          />
        )}

        {/* KPI Metric Strip (Figma Row 1) */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          {/* Card 1: Monitored Targets */}
          <Card>
            <CardContent className="p-5 flex items-center justify-between">
              <div className="space-y-1">
                <span className="text-xs font-medium text-slate-400">Monitored Targets</span>
                <div className="text-2xl font-bold text-white">
                  {stats ? stats.totalTargets : "—"}
                </div>
                <div className="flex items-center gap-1 text-[11px] text-emerald-400">
                  <TrendingUp className="w-3 h-3" />
                  <span>100% telemetry coverage</span>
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
                <span className="text-xs font-medium text-slate-400">Active Vulnerabilities</span>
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
          <PostureMetricCard stats={stats} />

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
              <div className="h-64 w-full">
                {stats?.postureTrends && (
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
              <Link href="/dashboard/code-analysis">
                <Button size="sm" variant="primary" className="gap-1.5 text-xs">
                  Launch SAST Workspace <ArrowUpRight className="w-3.5 h-3.5" />
                </Button>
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
        onClose={() => setIsScanModalOpen(false)}
        title="Execute Security Audit"
        description="Select a monitored target or enter a new URL for automated vulnerability probing."
      >
        <form onSubmit={handleLaunchScan} className="space-y-4">
          <div className="space-y-1.5">
            <label className="text-xs font-medium text-slate-300">Monitored Target</label>
            <select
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
              <label className="text-xs font-medium text-slate-300">Custom Target URL</label>
              <input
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

      {/* Demo Sandbox Opt-in Modal */}
      <Modal
        isOpen={isDemoModalOpen}
        onClose={() => setIsDemoModalOpen(false)}
        title="Load Interactive Demo Sandbox?"
        description="Populate your workspace with sample evaluation targets and vulnerability reports."
      >
        <div className="space-y-4">
          <p className="text-xs text-slate-300 leading-relaxed">
            This will populate 3 demonstration perimeters (<code className="text-brand-300 font-mono">api.veydris.io</code>, <code className="text-brand-300 font-mono">staging.veydris.io</code>, <code className="text-brand-300 font-mono">auth.veydris.io</code>) with pre-computed OWASP Top 10 findings, compliance telemetry, and posture scores.
          </p>
          <div className="p-3 rounded-lg bg-amber-500/10 border border-amber-500/30 text-amber-300 text-xs flex items-center gap-2">
            <Sparkles className="w-4 h-4 flex-shrink-0 text-amber-400" />
            <span>Evaluation Sandbox Mode: You can remove these targets or replace them with your production domains at any time.</span>
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={() => setIsDemoModalOpen(false)}
            >
              Cancel
            </Button>
            <Button
              type="button"
              variant="primary"
              size="sm"
              isLoading={isDemoLoading}
              onClick={handleLoadDemoData}
            >
              Confirm &amp; Load Sandbox Data
            </Button>
          </div>
        </div>
      </Modal>
    </div>
  );
}
