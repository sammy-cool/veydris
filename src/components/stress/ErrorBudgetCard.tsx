"use client";

import React from "react";
import { Flame, Clock, ShieldAlert, CheckCircle2, AlertOctagon } from "lucide-react";
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/Card";
import { SreErrorBudgetBurn } from "@/lib/stress/types";

interface ErrorBudgetCardProps {
  errorBudget: SreErrorBudgetBurn;
}

function getBurnSeverityBadge(severity: SreErrorBudgetBurn["burnSeverity"]) {
  switch (severity) {
    case "HEALTHY":
      return "bg-emerald-500/20 text-emerald-400 border-emerald-500/40";
    case "ELEVATED":
      return "bg-amber-500/20 text-amber-400 border-amber-500/40";
    case "CRITICAL":
      return "bg-orange-500/20 text-orange-400 border-orange-500/40";
    case "EXHAUSTED":
    default:
      return "bg-rose-500/20 text-rose-400 border-rose-500/40";
  }
}

function getRiskBadge(risk: SreErrorBudgetBurn["financialRiskRating"]) {
  switch (risk) {
    case "LOW":
      return "text-emerald-400 border-emerald-500/30 bg-emerald-500/10";
    case "MODERATE":
      return "text-amber-400 border-amber-500/30 bg-amber-500/10";
    case "SEVERE":
      return "text-orange-400 border-orange-500/30 bg-orange-500/10";
    case "CATASTROPHIC":
    default:
      return "text-rose-400 border-rose-500/30 bg-rose-500/10";
  }
}

export function ErrorBudgetCard({ errorBudget }: ErrorBudgetCardProps) {
  const isHealthy = errorBudget.burnSeverity === "HEALTHY";

  return (
    <Card className="border-brand-500/30 bg-navy-900/60">
      <CardHeader className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <Flame className="w-4 h-4 text-orange-400" />
            <CardTitle>Google SRE Error Budget Burn &amp; Financial Risk</CardTitle>
          </div>
          <p className="text-xs text-slate-400">
            Real-time consumption velocity of 30-day error budget against {errorBudget.targetSla}% SLA
          </p>
        </div>
        <div className="flex items-center gap-2">
          <span className="text-xs text-slate-400">Burn Severity:</span>
          <span
            className={`text-xs font-bold px-2.5 py-1 rounded-md border ${getBurnSeverityBadge(
              errorBudget.burnSeverity
            )}`}
          >
            {errorBudget.burnSeverity} ({errorBudget.burnRateMultiplier}x)
          </span>
        </div>
      </CardHeader>
      <CardContent className="p-5 space-y-4">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 p-4 rounded-lg bg-navy-950 border border-navy-800">
          <div>
            <span className="text-[11px] text-slate-400">Burn Rate Multiplier</span>
            <div className="text-2xl font-bold font-mono text-orange-400 mt-0.5">
              {errorBudget.burnRateMultiplier}x
            </div>
            <span className="text-[10px] text-slate-500">
              {errorBudget.burnRateMultiplier <= 1
                ? "Safe baseline (<1x)"
                : `${errorBudget.burnRateMultiplier}x normal budget rate`}
            </span>
          </div>

          <div>
            <span className="text-[11px] text-slate-400">Time to Budget Exhaustion</span>
            <div className="text-xl font-bold text-white mt-0.5 flex items-center gap-1.5">
              <Clock className="w-4 h-4 text-slate-400" />
              <span>{errorBudget.timeToBudgetExhaustion}</span>
            </div>
            <span className="text-[10px] text-slate-500">Until 30-day budget hits zero</span>
          </div>

          <div>
            <span className="text-[11px] text-slate-400">Financial Risk Tier</span>
            <div className="mt-1">
              <span
                className={`inline-block text-xs font-bold px-2 py-0.5 rounded border ${getRiskBadge(
                  errorBudget.financialRiskRating
                )}`}
              >
                {errorBudget.financialRiskRating} RISK
              </span>
            </div>
            <span className="text-[10px] text-slate-500">SLA penalty exposure</span>
          </div>

          <div>
            <span className="text-[11px] text-slate-400">SLO Compliance Status</span>
            <div className="mt-1 flex items-center gap-1.5">
              {isHealthy ? (
                <>
                  <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                  <span className="text-xs font-bold text-emerald-400">
                    {errorBudget.sloComplianceStatus}
                  </span>
                </>
              ) : (
                <>
                  <AlertOctagon className="w-4 h-4 text-rose-400" />
                  <span className="text-xs font-bold text-rose-400">
                    {errorBudget.sloComplianceStatus}
                  </span>
                </>
              )}
            </div>
            <span className="text-[10px] text-slate-500">
              Observed error rate: {errorBudget.observedErrorRatePct}%
            </span>
          </div>
        </div>

        <div className="p-3 rounded-lg bg-navy-950/70 border border-navy-800 text-xs text-slate-300 flex items-start gap-2.5">
          <ShieldAlert className="w-4 h-4 text-brand-400 shrink-0 mt-0.5" />
          <div className="text-[11px] leading-relaxed">
            <strong className="text-white">Google SRE Principle:</strong> At a 14.4x burn rate, 2% of the monthly error budget is consumed in just 1 hour, triggering automated paging alerts. With {errorBudget.observedErrorRatePct}% observed error rate under stress, your system is running at a{" "}
            <span className="font-semibold text-orange-300">{errorBudget.burnRateMultiplier}x consumption velocity</span> against the {errorBudget.targetSla}% SLA target.
          </div>
        </div>
      </CardContent>
    </Card>
  );
}
