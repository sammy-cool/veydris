"use client";

import React from "react";
import { ShieldCheck } from "lucide-react";
import { Card, CardContent } from "@/components/ui/Card";
import { InfoTooltip } from "@/components/ui/InfoTooltip";
import { DashboardStatsDto } from "@/types";
import { getScoreGrade } from "@/lib/domain/calculator";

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
    A: "Grade A • Recorded findings",
    B: "Grade B • Recorded findings",
    C: "Grade C • Recorded findings",
    D: "Grade D • Recorded findings",
    F: "Grade F • Recorded findings",
  };
  return labels[grade] ?? labels.F;
}

export function PostureMetricCard({
  stats,
  scopeLabel,
}: {
  stats: DashboardStatsDto | null;
  scopeLabel?: string;
}) {
  const recorded = stats?.securityPostureScore;
  const score = stats && Number.isSafeInteger(stats.totalTargets) && stats.totalTargets > 0 &&
    stats.unassessedTargets === 0 && typeof recorded === "number" &&
    recorded >= 0 && recorded <= 100 ? recorded : null;
  const scoreColor = score === null ? "text-slate-300" : getPostureScoreColor(score);
  const iconBoxClass = score === null
    ? "bg-navy-800/80 border-navy-700 text-slate-300"
    : getPostureIconBoxClass(score);
  let gradeLabel = "No recorded posture shown";
  if (stats) {
    gradeLabel = score === null ? "Assessment incomplete" : getPostureGradeLabel(score);
  }
  const displayedScore = score ?? "—";

  return (
    <Card>
      <CardContent className="p-5 flex items-center justify-between gap-2">
        <div className="space-y-1 min-w-0">
          <div className="flex items-center gap-1.5">
            <span className="text-xs font-medium text-slate-400">Finding-derived Posture</span>
            <InfoTooltip glossaryKey="cvss" />
          </div>
          <div className={`text-2xl font-bold flex items-baseline gap-1.5 ${scoreColor}`}>
            {displayedScore}
            <span className="text-xs text-slate-400 font-normal">/ 100</span>
          </div>
          <div className={`text-[11px] font-medium truncate ${scoreColor}`}>
            {scopeLabel && score !== null ? `${gradeLabel} • ${scopeLabel}` : gradeLabel}
          </div>
        </div>
        <div className={`w-10 h-10 rounded-lg flex items-center justify-center border shrink-0 ${iconBoxClass}`}>
          <ShieldCheck className="w-5 h-5" />
        </div>
      </CardContent>
    </Card>
  );
}
