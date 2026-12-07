"use client";

import React from "react";
import Link from "next/link";
import { ShieldAlert, ShieldCheck } from "lucide-react";
import { Button } from "@/components/ui/Button";
import { InfoTooltip } from "@/components/ui/InfoTooltip";
import { DashboardStatsDto } from "@/types";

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

function computeThreatPosture(stats: DashboardStatsDto, targetLabel?: string): ThreatPosture {
  const scopeLabel = targetLabel || "all monitored targets";
  if (stats.totalTargets === 0) {
    return {
      bannerClass: "bg-brand-950/30 border-brand-500/35",
      badgeClass: "bg-brand-600 text-white border-brand-400",
      code: "INIT",
      title: "Awaiting First Target (Onboarding)",
      tagClass: "bg-brand-500/20 text-brand-300 border border-brand-500/30",
      description: "No web targets are registered in this workspace yet. Add an authorized URL or run Quick Scan to measure live DEFCON threat posture.",
      actionHref: "/dashboard/targets",
      actionText: "Add First Target",
    };
  }
  if (stats.criticalVulnerabilities > 0) {
    return {
      bannerClass: "bg-red-950/40 border-red-500/40 shadow-lg shadow-red-950/20",
      badgeClass: "bg-red-600 text-white border-red-400 animate-pulse shadow-md shadow-red-500/30",
      code: "DEF-1",
      title: "DEFCON 1 (Critical Emergency)",
      tagClass: "bg-red-500/20 text-red-300 border border-red-500/30",
      description: `${stats.criticalVulnerabilities} Critical vulnerabilities detected in ${scopeLabel}. Immediate triage and remediation required.`,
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
      description: `${stats.highVulnerabilities} High severity findings flagged in ${scopeLabel}. Patching recommended.`,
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
      description: `${stats.mediumVulnerabilities} Medium severity findings flagged in ${scopeLabel}. Posture remains guarded.`,
    };
  }
  return {
    bannerClass: "bg-emerald-950/30 border-emerald-500/30",
    badgeClass: "bg-emerald-600 text-white border-emerald-400",
    code: "DEF-5",
    title: "DEFCON 5 (Hardened & Secure)",
    tagClass: "bg-emerald-500/20 text-emerald-300 border border-emerald-500/30",
    description: `All checked assets in ${scopeLabel} pass perimeter security standards with zero open critical/high findings.`,
  };
}

export function DefconThreatBanner({
  stats,
  targetLabel,
  onRunAuditClick,
}: {
  stats: DashboardStatsDto;
  targetLabel?: string;
  onRunAuditClick?: () => void;
}) {
  const posture = computeThreatPosture(stats, targetLabel);

  return (
    <div className={`p-4 rounded-xl border flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 transition-all ${posture.bannerClass}`}>
      <div className="flex items-center gap-3.5">
        <div className={`min-w-[3.5rem] h-10 px-2 rounded-lg flex items-center justify-center font-mono font-black text-xs sm:text-sm shrink-0 whitespace-nowrap border ${posture.badgeClass}`}>
          {posture.code}
        </div>
        <div className="space-y-0.5">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-xs font-bold uppercase tracking-wider text-white">
              SOC Threat Posture: {posture.title}
            </span>
            <InfoTooltip glossaryKey="defcon" />
            <span className={`text-[10px] font-semibold px-2 py-0.5 rounded-full ${posture.tagClass}`}>
              {targetLabel ? `Scope: ${targetLabel}` : "Active Heuristics"}
            </span>
          </div>
          <p className="text-xs text-slate-300">{posture.description}</p>
        </div>
      </div>

      <div className="shrink-0 flex items-center gap-2">
        {posture.actionHref && posture.actionText && (
          <Link href={posture.actionHref}>
            <Button size="sm" variant={stats.criticalVulnerabilities > 0 ? "danger" : "secondary"} className="text-xs gap-1.5 whitespace-nowrap">
              <ShieldAlert className="w-3.5 h-3.5" />
              {posture.actionText}
            </Button>
          </Link>
        )}
        {!(posture.actionHref && posture.actionText) && onRunAuditClick && (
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
