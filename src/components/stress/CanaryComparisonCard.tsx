"use client";

import React from "react";
import { GitCompare, ArrowUpRight, ArrowDownRight, CheckCircle2, AlertTriangle, Minus } from "lucide-react";
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/Card";
import { CanaryAbComparison } from "@/lib/stress/types";

interface CanaryComparisonCardProps {
  comparison: CanaryAbComparison;
  onClearBaseline?: () => void;
}

function getVerdictBadge(verdict: CanaryAbComparison["verdict"]) {
  switch (verdict) {
    case "SIGNIFICANT_IMPROVEMENT":
      return "bg-emerald-500/20 text-emerald-400 border-emerald-500/40";
    case "NEUTRAL_STABLE":
      return "bg-sky-500/20 text-sky-400 border-sky-500/40";
    case "REGRESSION_DETECTED":
    default:
      return "bg-rose-500/20 text-rose-400 border-rose-500/40";
  }
}

function renderRpsTrendIcon(deltaPct: number) {
  if (deltaPct > 0) return <ArrowUpRight className="w-4 h-4 text-emerald-400" />;
  if (deltaPct < 0) return <ArrowDownRight className="w-4 h-4 text-rose-400" />;
  return <Minus className="w-4 h-4 text-slate-400" />;
}

function renderLatencyTrendIcon(deltaPct: number) {
  if (deltaPct < 0) return <ArrowDownRight className="w-4 h-4 text-emerald-400" />;
  if (deltaPct > 0) return <ArrowUpRight className="w-4 h-4 text-rose-400" />;
  return <Minus className="w-4 h-4 text-slate-400" />;
}

function formatDelta(val: number, unit: string) {
  const sign = val > 0 ? "+" : "";
  return `${sign}${val}${unit}`;
}

export function CanaryComparisonCard({ comparison, onClearBaseline }: CanaryComparisonCardProps) {
  const isImprovement = comparison.verdict === "SIGNIFICANT_IMPROVEMENT";
  const isRegression = comparison.verdict === "REGRESSION_DETECTED";

  return (
    <Card className="border-indigo-500/40 bg-navy-900/70">
      <CardHeader className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <GitCompare className="w-4 h-4 text-indigo-400" />
            <CardTitle>Canary A/B Benchmark &amp; Regression Analysis</CardTitle>
          </div>
          <p className="text-xs text-slate-400">
            Automated performance differential between Baseline (Run A) and Canary (Run B)
          </p>
        </div>
        <div className="flex items-center gap-2">
          <span
            className={`text-xs font-bold px-3 py-1 rounded-md border ${getVerdictBadge(
              comparison.verdict
            )}`}
          >
            {comparison.verdict.replace(/_/g, " ")}
          </span>
          {onClearBaseline && (
            <button
              type="button"
              onClick={onClearBaseline}
              className="text-[11px] text-slate-400 hover:text-white min-h-[44px] sm:min-h-0 px-2.5 py-1 rounded border border-navy-700 bg-navy-800"
            >
              Reset Baseline
            </button>
          )}
        </div>
      </CardHeader>
      <CardContent className="p-5 space-y-4">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 p-4 rounded-lg bg-navy-950 border border-navy-800">
          <div>
            <span className="text-[11px] text-slate-400">Throughput Delta (RPS)</span>
            <div className="text-xl font-bold font-mono text-white mt-0.5 flex items-center gap-1">
              {renderRpsTrendIcon(comparison.rpsDeltaPct)}
              <span className={comparison.rpsDeltaPct >= 0 ? "text-emerald-400" : "text-rose-400"}>
                {formatDelta(comparison.rpsDelta, " rps")}
              </span>
            </div>
            <span className="text-[10px] text-slate-500">
              {formatDelta(comparison.rpsDeltaPct, "% capacity shift")}
            </span>
          </div>

          <div>
            <span className="text-[11px] text-slate-400">P95 Latency Shift</span>
            <div className="text-xl font-bold font-mono text-white mt-0.5 flex items-center gap-1">
              {renderLatencyTrendIcon(comparison.p95DeltaPct)}
              <span className={comparison.p95DeltaPct <= 0 ? "text-emerald-400" : "text-rose-400"}>
                {formatDelta(comparison.p95DeltaMs, "ms")}
              </span>
            </div>
            <span className="text-[10px] text-slate-500">
              {comparison.p95DeltaPct <= 0
                ? `${comparison.p95DeltaPct}% faster`
                : `+${comparison.p95DeltaPct}% slower`}
            </span>
          </div>

          <div>
            <span className="text-[11px] text-slate-400">Error Rate Delta</span>
            <div className="text-xl font-bold font-mono text-white mt-0.5">
              <span className={comparison.errorRateDeltaPct <= 0 ? "text-emerald-400" : "text-rose-400"}>
                {comparison.errorRateDeltaPct > 0 ? `+${comparison.errorRateDeltaPct}%` : `${comparison.errorRateDeltaPct}%`}
              </span>
            </div>
            <span className="text-[10px] text-slate-500">
              {comparison.errorRateDeltaPct <= 0 ? "Clean error stability" : "Error spike in Canary"}
            </span>
          </div>

          <div>
            <span className="text-[11px] text-slate-400">SRE Capacity Grade</span>
            <div className="text-base font-bold text-white mt-1 flex items-center gap-2">
              <span className="px-2 py-0.5 rounded bg-navy-800 border border-navy-700 text-xs">
                Run A: {comparison.gradeBefore}
              </span>
              <span className="text-slate-500">→</span>
              <span className="px-2 py-0.5 rounded bg-navy-800 border border-brand-500/40 text-brand-300 text-xs">
                Run B: {comparison.gradeAfter}
              </span>
            </div>
            <span className="text-[10px] text-slate-500">Deployment readiness verdict</span>
          </div>
        </div>

        <div className="p-3 rounded-lg bg-navy-950/70 border border-navy-800 text-xs text-slate-300 flex items-start gap-2.5">
          {isImprovement && <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />}
          {isRegression && <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />}
          {!isImprovement && !isRegression && <GitCompare className="w-4 h-4 text-sky-400 shrink-0 mt-0.5" />}
          <div className="text-[11px] leading-relaxed">
            <strong className="text-white">Canary Verdict:</strong> {comparison.summary}
          </div>
        </div>
      </CardContent>
    </Card>
  );
}
