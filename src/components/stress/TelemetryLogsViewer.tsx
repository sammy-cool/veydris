"use client";

import React, { useState, useMemo, useRef, useEffect } from "react";
import { Terminal, Download, Copy, Check, Search, Filter } from "lucide-react";
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/Card";
import { Button } from "@/components/ui/Button";
import { StressTelemetryLogEntry } from "@/lib/stress/types";
import { copyTextToClipboard } from "@/lib/utils";

interface TelemetryLogsViewerProps {
  logs: StressTelemetryLogEntry[];
}

function getPhaseColor(phase: StressTelemetryLogEntry["phase"]) {
  switch (phase) {
    case "SURGE":
      return "text-orange-400 bg-orange-500/10 border-orange-500/30";
    case "BASELINE":
      return "text-sky-400 bg-sky-500/10 border-sky-500/30";
    case "COOLDOWN":
      return "text-emerald-400 bg-emerald-500/10 border-emerald-500/30";
    case "DRAIN":
      return "text-purple-400 bg-purple-500/10 border-purple-500/30";
    case "WARMUP":
    default:
      return "text-slate-400 bg-slate-500/10 border-slate-500/30";
  }
}

export function TelemetryLogsViewer({ logs }: TelemetryLogsViewerProps) {
  const [searchTerm, setSearchTerm] = useState("");
  const [phaseFilter, setPhaseFilter] = useState<string>("ALL");
  const [copied, setCopied] = useState(false);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
    };
  }, []);

  const filteredLogs = useMemo(() => {
    const query = searchTerm.trim().toLowerCase();
    return logs.filter((log) => {
      const matchesPhase = phaseFilter === "ALL" || log.phase === phaseFilter;
      const matchesSearch =
        query === "" ||
        log.logMessage.toLowerCase().includes(query) ||
        log.geoRegion.toLowerCase().includes(query) ||
        log.phase.toLowerCase().includes(query);
      return matchesPhase && matchesSearch;
    });
  }, [logs, phaseFilter, searchTerm]);

  const handleExportNdjson = () => {
    const ndjsonContent = logs.map((l) => JSON.stringify(l)).join("\n");
    const blob = new Blob([ndjsonContent], { type: "application/x-ndjson;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.setAttribute("download", `veydris-telemetry-stream-${Date.now()}.ndjson`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  const handleCopyLogs = async () => {
    const text = logs.map((l) => l.logMessage).join("\n");
    const ok = await copyTextToClipboard(text);
    if (!ok) return;
    setCopied(true);
    if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
    copyTimerRef.current = setTimeout(() => setCopied(false), 2000);
  };

  return (
    <Card className="border-navy-800 bg-navy-950/80">
      <CardHeader className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <Terminal className="w-4 h-4 text-brand-400" />
            <CardTitle>Generated model log ({logs.length}s window)</CardTitle>
          </div>
          <p className="text-xs text-slate-400">
            Synthetic time buckets and derived values; not a recording of network activity.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={handleCopyLogs}
            className="text-xs gap-1.5 min-h-[44px] sm:min-h-[32px] border-navy-700 text-slate-300 hover:text-white"
          >
            {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
            <span>{copied ? "Copied" : "Copy Logs"}</span>
          </Button>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={handleExportNdjson}
            className="text-xs gap-1.5 min-h-[44px] sm:min-h-[32px] border-brand-500/40 text-brand-300 hover:text-white"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export NDJSON</span>
          </Button>
        </div>
      </CardHeader>
      <CardContent className="p-4 sm:p-5 space-y-3">
        {/* Search & Phase Filters */}
        <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-2.5">
          <div className="relative flex-1">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              aria-label="Filter telemetry logs"
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              placeholder="Filter logs by keyword, region, or metric..."
              className="w-full h-8 pl-8 pr-3 rounded-lg bg-navy-900 border border-navy-800 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-brand-500"
            />
          </div>

          <div className="flex items-center gap-1.5 overflow-x-auto pb-1 sm:pb-0">
            <Filter className="w-3 h-3 text-slate-500 shrink-0" />
            {["ALL", "WARMUP", "BASELINE", "SURGE", "DRAIN", "COOLDOWN"].map((phase) => (
              <button
                key={phase}
                type="button"
                aria-pressed={phaseFilter === phase}
                onClick={() => setPhaseFilter(phase)}
                className={`text-[10px] font-semibold min-h-[44px] sm:min-h-0 px-2.5 py-1 rounded border transition-colors ${
                  phaseFilter === phase
                    ? "bg-brand-600 border-brand-500 text-white"
                    : "bg-navy-900 border-navy-800 text-slate-400 hover:text-white"
                }`}
              >
                {phase}
              </button>
            ))}
          </div>
        </div>

        {/* Structured Log Terminal Window */}
        <div className="rounded-lg bg-navy-950 border border-navy-800/80 p-3 max-h-72 overflow-y-auto font-mono text-[11px] leading-relaxed space-y-1.5">
          {filteredLogs.length === 0 ? (
            <div className="text-slate-500 text-center py-6">No telemetry logs match the active filter criteria.</div>
          ) : (
            filteredLogs.map((entry) => (
              <div
                key={entry.second}
                className="flex flex-col sm:flex-row sm:items-center justify-between gap-1 p-1.5 rounded hover:bg-navy-900/60 transition-colors border-b border-navy-900/40 last:border-0"
              >
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="text-slate-500 text-[10px]">T+{entry.second}s</span>
                  <span
                    className={`text-[9px] font-bold px-1.5 py-0.5 rounded border uppercase tracking-wider ${getPhaseColor(
                      entry.phase
                    )}`}
                  >
                    {entry.phase}
                  </span>
                  <span className="text-slate-400 font-semibold text-[10px] bg-navy-900 px-1.5 py-0.5 rounded border border-navy-800">
                    {entry.geoRegion}
                  </span>
                  <span className="text-slate-300">
                    workers=<strong className="text-white">{entry.activeWorkers}</strong>
                  </span>
                  <span className="text-brand-300">
                    rps=<strong className="text-brand-400">{entry.dispatchedRps}</strong>
                  </span>
                  <span className="text-amber-300">
                    p95=<strong className="text-amber-400">{entry.p95LatencyMs}ms</strong>
                  </span>
                  <span className="text-orange-400 text-[10px]">
                    burn={entry.burnRate}x
                  </span>
                </div>
                <div className="text-slate-500 text-[10px] sm:text-right shrink-0">
                  <span className="text-emerald-400">2xx:{entry.status2xx}</span>
                  {entry.status4xx > 0 && <span className="text-amber-400 ml-1.5">4xx:{entry.status4xx}</span>}
                  {entry.status5xx > 0 && <span className="text-rose-400 ml-1.5">5xx:{entry.status5xx}</span>}
                </div>
              </div>
            ))
          )}
        </div>
      </CardContent>
    </Card>
  );
}
