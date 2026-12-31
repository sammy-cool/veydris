"use client";

import React from "react";
import { Timer, AlertTriangle, CheckCircle2, Cpu } from "lucide-react";
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/Card";
import { AutoscalingCooldownMetrics } from "@/lib/stress/types";

interface AutoscalingCooldownCardProps {
  metrics: AutoscalingCooldownMetrics;
}

function getRecoveryStatusBadge(status: AutoscalingCooldownMetrics["recoveryStatus"]) {
  switch (status) {
    case "IMMEDIATE":
      return "bg-emerald-500/20 text-emerald-400 border-emerald-500/40";
    case "ACCEPTABLE":
      return "bg-sky-500/20 text-sky-400 border-sky-500/40";
    case "DEGRADED":
      return "bg-amber-500/20 text-amber-400 border-amber-500/40";
    case "RESOURCE_LEAK_SUSPECTED":
    default:
      return "bg-rose-500/20 text-rose-400 border-rose-500/40";
  }
}

export function AutoscalingCooldownCard({ metrics }: AutoscalingCooldownCardProps) {
  const isRecovered = metrics.recoveryStatus === "IMMEDIATE" || metrics.recoveryStatus === "ACCEPTABLE";

  return (
    <Card className="border-brand-500/30 bg-navy-900/60">
      <CardHeader className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <Timer className="w-4 h-4 text-sky-400" />
            <CardTitle>Autoscaling Cooldown &amp; MTTR Stress Resilience</CardTitle>
          </div>
          <p className="text-xs text-slate-400">
            Post-burst resource drain telemetry: latency normalization and connection leak detection
          </p>
        </div>
        <div className="flex items-center gap-2">
          <span className="text-xs text-slate-400">Recovery Status:</span>
          <span
            className={`text-xs font-bold px-2.5 py-1 rounded-md border ${getRecoveryStatusBadge(
              metrics.recoveryStatus
            )}`}
          >
            {metrics.recoveryStatus}
          </span>
        </div>
      </CardHeader>
      <CardContent className="p-5 space-y-4">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 p-4 rounded-lg bg-navy-950 border border-navy-800">
          <div>
            <span className="text-[11px] text-slate-400">Estimated recovery time</span>
            <div className="text-2xl font-bold font-mono text-white mt-0.5">
              {metrics.mttrSeconds}s
            </div>
            <span className="text-[10px] text-slate-500">
              {metrics.mttrSeconds <= 3 ? "Short estimated recovery" : "Possible cooldown delay"}
            </span>
          </div>

          <div>
            <span className="text-[11px] text-slate-400">Pre-Burst Baseline Latency</span>
            <div className="text-xl font-bold font-mono text-emerald-400 mt-0.5">
              {metrics.preBurstBaselineLatencyMs}ms
            </div>
            <span className="text-[10px] text-slate-500">Before surge injection</span>
          </div>

          <div>
            <span className="text-[11px] text-slate-400">Post-Burst Recovery Latency</span>
            <div className="text-xl font-bold font-mono text-sky-400 mt-0.5">
              {metrics.postBurstRecoveryLatencyMs}ms
            </div>
            <span className="text-[10px] text-slate-500">
              {metrics.postBurstRecoveryLatencyMs <= metrics.preBurstBaselineLatencyMs * 1.25
                ? "Restored to baseline"
                : "Lingering memory/thread load"}
            </span>
          </div>

          <div>
            <span className="text-[11px] text-slate-400">Recovery signal</span>
            <div className="mt-1 flex items-center gap-1.5">
              {metrics.connectionLeakDetected ? (
                <>
                  <AlertTriangle className="w-4 h-4 text-rose-400" />
                  <span className="text-xs font-bold text-rose-400">CHECK RESOURCE USAGE</span>
                </>
              ) : (
                <>
                  <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                  <span className="text-xs font-bold text-emerald-400">NO LEAK SIGNAL</span>
                </>
              )}
            </div>
            <span className="text-[10px] text-slate-500">
              {metrics.connectionLeakDetected ? "Review connection metrics" : "Socket state was not measured"}
            </span>
          </div>
        </div>

        {/* Warning or Success Callout */}
        {metrics.connectionLeakDetected ? (
          <div className="p-3 rounded-lg bg-rose-950/40 border border-rose-500/30 text-xs text-rose-300 flex items-start gap-2.5">
            <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
            <div className="text-[11px] leading-relaxed">
              <strong className="text-white">Possible resource pressure.</strong> Post-burst latency remained elevated ({metrics.postBurstRecoveryLatencyMs}ms vs {metrics.preBurstBaselineLatencyMs}ms baseline) after worker drain. Ensure database connection pool timeouts and HTTP keep-alive timeouts are properly configured.
            </div>
          </div>
        ) : (
          <div className="p-3 rounded-lg bg-navy-950/70 border border-navy-800 text-xs text-slate-300 flex items-start gap-2.5">
            <Cpu className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
            <div className="text-[11px] leading-relaxed">
              <strong className="text-white">Recovery estimate</strong> Application {isRecovered ? "seamlessly shed peak load" : "gradually shed peak load"} from {metrics.peakRps} RPS down to {metrics.cooldownRps} RPS within {metrics.mttrSeconds}s, based on the supplied timeline. Confirm resource recovery using host metrics.
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
