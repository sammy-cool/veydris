"use client";

import React from "react";
import {
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  CheckCircle2,
  Lock,
  Cpu,
} from "lucide-react";
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/Card";
import { Badge } from "@/components/ui/Badge";
import { CyberThreatScorecard, ThreatPayloadAudit } from "@/lib/stress/types";

interface CyberThreatScorecardCardProps {
  scorecard: CyberThreatScorecard;
  audits?: ThreatPayloadAudit[];
}

function getPostureBadge(posture: CyberThreatScorecard["securityPostureGrade"]) {
  switch (posture) {
    case "SECURE_HARDENED":
      return "bg-emerald-500/20 text-emerald-400 border-emerald-500/40";
    case "ADEQUATE":
      return "bg-sky-500/20 text-sky-400 border-sky-500/40";
    case "PERIMETER_AT_RISK":
      return "bg-amber-500/20 text-amber-400 border-amber-500/40";
    case "UNASSESSED":
      return "bg-slate-800 text-slate-300 border-slate-700";
    case "HIGHLY_VULNERABLE":
    default:
      return "bg-rose-500/20 text-rose-400 border-rose-500/40";
  }
}

function getVerdictBadgeVariant(verdict: ThreatPayloadAudit["threatVerdict"]) {
  switch (verdict) {
    case "BLOCKED_BY_WAF":
      return "bg-emerald-500/10 text-emerald-400 border-emerald-500/30";
    case "RATE_LIMITED_429":
      return "bg-amber-500/10 text-amber-400 border-amber-500/30";
    case "POTENTIAL_EXPLOIT_LEAK":
      return "bg-rose-500/10 text-rose-400 border-rose-500/30";
    case "ORIGIN_ERROR_5XX":
    default:
      return "bg-orange-500/10 text-orange-400 border-orange-500/30";
  }
}

function getMitreStatusBadge(status: CyberThreatScorecard["mitreCoverage"][number]["status"]) {
  switch (status) {
    case "PROTECTED":
      return "bg-emerald-500/15 text-emerald-300 border-emerald-500/30";
    case "PARTIALLY_SHIELDED":
      return "bg-amber-500/15 text-amber-300 border-amber-500/30";
    case "UNASSESSED":
      return "bg-slate-800 text-slate-300 border-slate-700";
    case "EXPOSED":
    default:
      return "bg-rose-500/15 text-rose-300 border-rose-500/30";
  }
}

export function CyberThreatScorecardCard({ scorecard, audits = [] }: CyberThreatScorecardCardProps) {
  const inconclusiveCount = scorecard.inconclusiveCount ?? 0;
  const hasSamples = scorecard.totalAttacksSimulated > inconclusiveCount;
  const emptyOutcome = inconclusiveCount > 0 ? "No conclusive outcomes" : "No recorded samples";
  let outcome = emptyOutcome;
  if (hasSamples) {
    outcome = scorecard.securityPostureGrade === "UNASSESSED"
      ? "Grade unavailable for mixed or unverified evidence"
      : `${scorecard.securityPostureGrade.replace(/_/g, " ")} (${scorecard.deflectionRatePct}% Deflected)`;
  }
  const telemetryLabels = {
    LIVE_WIRE: "LIVE WIRE TELEMETRY",
    CALIBRATED_MODEL: "ILLUSTRATIVE MODEL",
    MIXED_OR_UNVERIFIED: "MIXED OR UNVERIFIED EVIDENCE",
  };
  return (
    <Card className="border-brand-500/40 bg-navy-900/70">
      <CardHeader className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-brand-400" />
            <CardTitle>Cyber Attack &amp; Threat Defense Scorecard (BAS)</CardTitle>
          </div>
          <p className="text-xs text-slate-400">
            Illustrative outcome categories; this scorecard does not establish actual defense effectiveness.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Badge
            variant={scorecard.telemetryMode === "LIVE_WIRE" ? "success" : "primary"}
            className="text-[11px]"
          >
            {telemetryLabels[scorecard.telemetryMode ?? "MIXED_OR_UNVERIFIED"]}
          </Badge>
          <span className="text-xs text-slate-400">Model outcome:</span>
          <span
            className={`text-xs font-bold px-2.5 py-1 rounded-md border ${getPostureBadge(
              hasSamples ? scorecard.securityPostureGrade : "UNASSESSED"
            )}`}
          >
            {outcome}
          </span>
        </div>
      </CardHeader>
      <CardContent className="p-5 space-y-5">
        {/* KPI Grid */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 p-4 rounded-lg bg-navy-950 border border-navy-800">
          <div>
            <span className="text-[11px] text-slate-400">Threat Deflection Ratio</span>
            <div className="text-2xl font-bold font-mono text-emerald-400 mt-0.5">
              {hasSamples ? `${scorecard.deflectionRatePct}%` : "—"}
            </div>
            <span className="text-[10px] text-slate-500">
              Model-assigned ratio, not a verified block rate
            </span>
          </div>

          <div>
            <span className="text-[11px] text-slate-400">Attacks Simulated</span>
            <div className="text-xl font-bold font-mono text-white mt-0.5 flex items-center gap-1.5">
              <Cpu className="w-4 h-4 text-brand-400" />
              <span>{scorecard.totalAttacksSimulated} Payloads</span>
            </div>
            <span className="text-[10px] text-slate-500">SQLi, XSS, Brute Force &amp; Port Sweeps</span>
            {inconclusiveCount > 0 && <p className="text-[10px] text-slate-400">{inconclusiveCount} inconclusive</p>}
          </div>

          <div>
            <span className="text-[11px] text-slate-400">Mitigated by Perimeter</span>
            <div className="text-xl font-bold font-mono text-white mt-0.5 flex items-center gap-1.5">
              <ShieldCheck className="w-4 h-4 text-emerald-400" />
              <span>{scorecard.blockedCount} Blocked</span>
            </div>
            <span className="text-[10px] text-slate-500">Dropped by WAF / Rate Limiter</span>
          </div>

          <div>
            <span className="text-[11px] text-slate-400">Bypassed / Leaked</span>
            <div className="text-xl font-bold font-mono text-white mt-0.5 flex items-center gap-1.5">
              {scorecard.bypassedCount > 0 ? (
                <>
                  <AlertTriangle className="w-4 h-4 text-rose-400" />
                  <span className="text-rose-400">{scorecard.bypassedCount} Unshielded</span>
                </>
              ) : (
                <>
                  <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                  <span className="text-emerald-400">0 modelled bypasses</span>
                </>
              )}
            </div>
            <span className="text-[10px] text-slate-500">Payloads reaching origin servers</span>
          </div>
        </div>

        {/* MITRE ATT&CK Matrix Alignment */}
        <div className="space-y-2">
          <div className="text-xs font-semibold text-slate-300 flex items-center gap-1.5">
            <Lock className="w-3.5 h-3.5 text-brand-400" />
            <span>Illustrative MITRE ATT&amp;CK references (not coverage verification)</span>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
            {scorecard.mitreCoverage.map((m) => (
              <div
                key={m.tacticId}
                className="p-2.5 rounded-lg bg-navy-950 border border-navy-800 flex items-center justify-between"
              >
                <div>
                  <div className="font-mono font-bold text-xs text-white">{m.tacticId}</div>
                  <div className="text-[10px] text-slate-400 truncate max-w-[140px]">{m.name}</div>
                </div>
                <span
                  className={`text-[9px] font-bold px-1.5 py-0.5 rounded border uppercase ${getMitreStatusBadge(
                    m.status
                  )}`}
                >
                  {m.status.replace(/_/g, " ")}
                </span>
              </div>
            ))}
          </div>
        </div>

        {/* Critical Threat Alerts if any */}
        {scorecard.criticalThreatAlerts.length > 0 && (
          <div className="space-y-1.5">
            {scorecard.criticalThreatAlerts.map((alert, i) => (
              <div
                key={i}
                className="p-2.5 rounded-lg bg-rose-950/40 border border-rose-500/30 text-xs text-rose-300 flex items-start gap-2"
              >
                <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                <span className="text-[11px] leading-relaxed">{alert}</span>
              </div>
            ))}
          </div>
        )}

        {/* Threat Payload Audits Table */}
        {audits.length > 0 && (
          <div className="space-y-2">
            <div className="text-xs font-semibold text-slate-300 flex flex-wrap items-center justify-between gap-2">
              <span>Simulated Attack Vector Inspection ({audits.length} Payloads)</span>
              <Badge variant="INFO">Breach &amp; Attack Simulation (BAS)</Badge>
            </div>
            <div className="overflow-x-auto rounded-lg border border-navy-800">
              <table className="w-full text-left text-xs text-slate-300">
                <thead className="bg-navy-950 text-slate-400 border-b border-navy-800 uppercase tracking-wider text-[10px]">
                  <tr>
                    <th className="py-2.5 px-4">Threat Vector &amp; Payload</th>
                    <th className="py-2.5 px-4">Target Param / Port</th>
                    <th className="py-2.5 px-4">HTTP Status</th>
                    <th className="py-2.5 px-4">Defense Verdict</th>
                    <th className="py-2.5 px-4 text-right">CWE &amp; Remediation</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-navy-800 bg-navy-950/60 font-mono text-[11px]">
                  {audits.map((a) => (
                    <tr key={a.id} className="hover:bg-navy-900/60 transition-colors">
                      <td className="py-2.5 px-4">
                        <div className="font-semibold text-white font-sans">{a.category}</div>
                        <code className="text-amber-300 text-[10px] bg-navy-900 px-1 py-0.5 rounded border border-navy-800 block mt-0.5 truncate max-w-xs">
                          {a.payload}
                        </code>
                      </td>
                      <td className="py-2.5 px-4 text-slate-400 font-sans text-xs">
                        {a.targetParameterOrPort}
                      </td>
                      <td className="py-2.5 px-4 font-bold">
                        <span className={a.blocked ? "text-emerald-400" : "text-rose-400"}>
                          HTTP {a.httpStatus}
                        </span>
                        <span className="text-[10px] text-slate-500 block font-normal">{a.latencyMs}ms</span>
                      </td>
                      <td className="py-2.5 px-4">
                        <span
                          className={`text-[10px] font-bold px-2 py-0.5 rounded border uppercase inline-block ${getVerdictBadgeVariant(
                            a.threatVerdict
                          )}`}
                        >
                          {a.threatVerdict.replace(/_/g, " ")}
                        </span>
                      </td>
                      <td className="py-2.5 px-4 text-right font-sans">
                        <div className="text-[10px] font-bold text-slate-300">{a.cweReference}</div>
                        <div className="text-[10px] text-slate-500 mt-0.5 max-w-xs ml-auto truncate">
                          {a.recommendation}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
