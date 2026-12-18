"use client";

import React, { useEffect, useState, useRef } from "react";
import Link from "next/link";
import {
  Radio,
  Terminal,
  Clock,
  CheckCircle2,
  RefreshCw,
  Copy,
  Check,
} from "lucide-react";
import { TopHeader } from "@/components/layout/TopHeader";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/Card";
import { Modal } from "@/components/ui/Modal";
import { ScanJobDto, TargetDto, ScanProfile } from "@/types";
import { formatDuration, formatDate, copyTextToClipboard } from "@/lib/utils";
import { useCurrentUser } from "@/hooks/useCurrentUser";
import { isOperatorOrAdmin } from "@/config/rbac";
import { subscribeWorkspaceEvents } from "@/lib/events/subscribeWorkspaceEvents";
import { readScanStream, type ScanStreamEvent } from "@/components/scans/readScanStream";

function getLogLineClasses(line: string): string {
  if (line.includes("CRITICAL") || line.includes("ERROR")) return "text-red-400 font-semibold";
  if (line.includes("HIGH")) return "text-amber-400";
  if (line.includes("Finding Discovered")) return "text-brand-300 font-semibold";
  if (line.includes("complete") || line.includes("Audit complete")) return "text-emerald-400 font-bold";
  return "text-slate-300";
}

function getConsoleLogClasses(line: string): string {
  if (line.includes("error") || line.includes("critical")) return "text-red-400";
  if (line.includes("completed")) return "text-emerald-400 font-semibold";
  return "text-slate-300";
}

function getScanSummary(scans: ScanJobDto[], isLoading: boolean, loadError: string | null, activeEngineCount: number | null) {
  return {
    count: isLoading || (loadError && scans.length === 0) ? "—" : scans.length,
    averageDuration: scans.length > 0
      ? `${Math.round(scans.reduce((total, scan) => total + scan.durationSec, 0) / scans.length)}s`
      : "—",
    engines: activeEngineCount === null ? "Status unavailable" : `${activeEngineCount} Active Engines`,
  };
}

function getStreamPresentation(failed: boolean, progress: number, simulation: boolean) {
  if (failed) {
    return {
      title: "Scan stream interrupted",
      description: "Logs are preserved. Refresh scan history to check this run before starting another.",
      indicatorClass: "bg-rose-400",
      badge: "INTERRUPTED",
    };
  }
  if (simulation) return {
    title: `Simulation progress (${progress}%)`,
    description: "Sample data only. No measured findings or posture changes are stored.",
    indicatorClass: "bg-brand-400",
    badge: "SIMULATION",
  };
  return {
    title: `Live SSE Telemetry Stream: In Progress (${progress}%)`,
    description: "Streaming live DAST probe traces line-by-line via Server-Sent Events",
    indicatorClass: "bg-brand-400 animate-ping",
    badge: "STREAMING LIVE",
  };
}

function processScanStreamEvent(
  evt: ScanStreamEvent,
  setLiveLogs: React.Dispatch<React.SetStateAction<string[]>>,
  setLiveProgress: React.Dispatch<React.SetStateAction<number>>,
  setSelectedScan: (scan: ScanJobDto) => void,
  fetchScans: () => Promise<void>
) {
  if (evt.type === "START" || evt.type === "LOG") {
    setLiveLogs((prev) => [...prev, evt.message]);
    if (typeof evt.progress === "number") setLiveProgress(evt.progress);
  } else if (evt.type === "FINDING") {
    setLiveLogs((prev) => [
      ...prev,
      `[${evt.evidenceMode === "SIMULATED" ? "Sample finding" : "Finding Discovered"}] [${evt.finding.severity}] ${evt.finding.title} (${evt.finding.affectedUrl})`,
    ]);
  } else if (evt.type === "COMPLETE") {
    setLiveProgress(100);
    setLiveLogs((prev) => [...prev, evt.message]);
    setSelectedScan(evt.scanJob);
    void fetchScans();
  }
}

function renderScanTableRows(
  isLoading: boolean,
  scans: ScanJobDto[],
  selectedScan: ScanJobDto | null,
  setSelectedScan: (scan: ScanJobDto) => void,
  loadError: string | null
) {
  if (isLoading) {
    return (
      <tr>
        <td colSpan={7} className="py-8 text-center text-slate-500">
          Loading scan jobs...
        </td>
      </tr>
    );
  }

  if (scans.length === 0) {
    return (
      <tr>
        <td colSpan={7} className="py-8 text-center text-slate-500">
          {loadError ? "Scan history is unavailable. Use Retry to load it." : "No scans executed. Launch a new scan to begin."}
        </td>
      </tr>
    );
  }

  return scans.map((scan) => (
    <tr
      key={scan.id}
      onClick={() => setSelectedScan(scan)}
      className={`hover:bg-navy-850/60 transition-colors cursor-pointer ${
        selectedScan?.id === scan.id ? "bg-navy-850/80" : ""
      }`}
    >
      <td className="py-3.5 px-5 font-semibold text-white">
        {scan.targetName}
      </td>
      <td className="py-3.5 px-5 font-mono text-slate-300">
        {scan.profile}
      </td>
      <td className="py-3.5 px-5">
        <Badge variant={scan.status === "COMPLETED" ? "success" : "warning"}>
          {scan.status}
        </Badge>
      </td>
      <td className="py-3.5 px-5 font-bold text-white">
        {scan.status === "SIMULATED" ? "Sample only" : `${scan.findingsCount} findings`}
      </td>
      <td className="py-3.5 px-5 font-mono text-slate-400">
        {formatDuration(scan.durationSec)}
      </td>
      <td className="py-3.5 px-5 text-slate-400">
        {formatDate(scan.completedAt || scan.createdAt)}
      </td>
      <td className="py-3.5 px-5 text-right">
        <div className="flex items-center justify-end gap-2.5" onClick={(e) => e.stopPropagation()}>
          <button
            type="button"
            onClick={() => setSelectedScan(scan)}
            className="text-brand-400 hover:text-brand-300 text-[11px] font-medium min-h-[44px] sm:min-h-0 flex items-center"
          >
            View Logs
          </button>
          {scan.findingsCount > 0 && (
            <Link
              href={`/dashboard/vulnerabilities?targetId=${scan.targetId}`}
              className="text-slate-400 hover:text-brand-300 text-[11px] underline"
            >
              Findings ({scan.findingsCount})
            </Link>
          )}
        </div>
      </td>
    </tr>
  ));
}

export default function ScansPage() {
  const sessionUser = useCurrentUser();
  const canOperate = isOperatorOrAdmin(sessionUser.role);
  const [scans, setScans] = useState<ScanJobDto[]>([]);
  const [targets, setTargets] = useState<TargetDto[]>([]);
  const [selectedScan, setSelectedScan] = useState<ScanJobDto | null>(null);
  const [isLoading, setIsLoading] = useState(true);

  // New Scan Modal State
  const [isModalOpen, setIsModalOpen] = useState(false);
  // null means the target list has not loaded; an empty string is an explicit custom endpoint.
  const [selectedTargetId, setSelectedTargetId] = useState<string | null>(null);
  const [customUrl, setCustomUrl] = useState("");
  const [selectedProfile, setSelectedProfile] = useState<ScanProfile>("OWASP_TOP_10");
  const [isLiveProbe, setIsLiveProbe] = useState(true);
  const [streamSimulation, setStreamSimulation] = useState(false);
  const [isScanning, setIsScanning] = useState(false);
  const [streamFailed, setStreamFailed] = useState(false);
  const [liveLogs, setLiveLogs] = useState<string[]>([]);
  const [liveProgress, setLiveProgress] = useState(0);
  const [copiedLogs, setCopiedLogs] = useState(false);
  const [activeEngineCount, setActiveEngineCount] = useState<number | null>(null);
  const [scanError, setScanError] = useState<string | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [modalError, setModalError] = useState<string | null>(null);
  const fetchAbortRef = useRef<AbortController | null>(null);
  const streamAbortRef = useRef<AbortController | null>(null);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const handleCopyLogs = async (logs: string[]) => {
    const ok = await copyTextToClipboard(logs.join("\n"));
    if (!ok) return;
    setCopiedLogs(true);
    if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
    copyTimerRef.current = setTimeout(() => setCopiedLogs(false), 2000);
  };

  const fetchScansAndTargets = async (silent = false) => {
    if (fetchAbortRef.current) fetchAbortRef.current.abort();
    const controller = new AbortController();
    fetchAbortRef.current = controller;
    try {
      if (!silent) setIsLoading(true);
      const [scansRes, targetsRes] = await Promise.all([
        fetch("/api/scans", { signal: controller.signal }),
        fetch("/api/targets", { signal: controller.signal }),
      ]);
      if (scansRes.status === 401 || targetsRes.status === 401) {
        window.location.assign("/login");
        return;
      }
      const scansData = await scansRes.json().catch(() => null);
      const targetsData = await targetsRes.json().catch(() => null);
      if (controller.signal.aborted) return;

      const scansLoaded = scansRes.ok && Array.isArray(scansData);
      const targetsLoaded = targetsRes.ok && Array.isArray(targetsData);
      if (!scansLoaded || !targetsLoaded) {
        setLoadError(scansData?.error || targetsData?.error || "Failed to load scan telemetry.");
      } else {
        setLoadError(null);
      }
      if (targetsLoaded) {
        setTargets(targetsData);
        setSelectedTargetId((prev) => {
          if (prev === null) return targetsData[0]?.id || "";
          return prev && !targetsData.some((target: TargetDto) => target.id === prev) ? "" : prev;
        });
      }
      if (scansLoaded) {
        setScans(scansData);
        setSelectedScan((prev) => scansData.find((scan: ScanJobDto) => scan.id === prev?.id) || scansData[0] || null);
      }
    } catch (err) {
      if (err instanceof Error && err.name === "AbortError") return;
      setLoadError("Network error while loading scans. Previously loaded records are still shown.");
    } finally {
      if (!controller.signal.aborted) {
        setIsLoading(false);
      }
    }
  };

  useEffect(() => {
    fetchScansAndTargets();
    fetch("/api/health")
      .then((res) => (res.ok ? res.json().catch(() => null) : null))
      .then((data) => {
        if (data?.engines && typeof data.engines === "object") {
          const count = Object.values(data.engines).filter((v) => v === "active").length;
          setActiveEngineCount(count);
        }
      })
      .catch(() => null);
    const unsubscribe = subscribeWorkspaceEvents(
      () => {
        void fetchScansAndTargets(true);
      },
      ["SCAN_PROGRESS", "TARGET_UPDATED"]
    );

    return () => {
      unsubscribe();
      if (fetchAbortRef.current) fetchAbortRef.current.abort();
      if (streamAbortRef.current) streamAbortRef.current.abort();
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleLaunchScan = async (e: React.FormEvent) => {
    e.preventDefault();
    setModalError(null);
    setScanError(null);
    const trimmedCustom = customUrl.trim();
    if (!selectedTargetId && !trimmedCustom) {
      setModalError("Please select a monitored target or provide a custom URL.");
      return;
    }
    if (streamAbortRef.current) streamAbortRef.current.abort();
    const streamController = new AbortController();
    streamAbortRef.current = streamController;

    setStreamSimulation(!isLiveProbe);
    setIsScanning(true);
    setStreamFailed(false);
    setIsModalOpen(false);
    setLiveProgress(5);
    const targetObj = targets.find((t) => t.id === selectedTargetId);
    const targetName = targetObj ? targetObj.name : trimmedCustom || "Target Domain";
    setLiveLogs([`[SSE Stream] Connecting to heuristic scan engine for ${targetName}...`]);

    try {
      const res = await fetch("/api/scans/stream", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        signal: streamController.signal,
        body: JSON.stringify({
          targetId: selectedTargetId || undefined,
          targetUrl: !selectedTargetId ? trimmedCustom : undefined,
          profile: selectedProfile,
          mockMode: !isLiveProbe,
        }),
      });

      if (!res.ok) {
        const errData = await res.json().catch(() => null);
        throw new Error(errData?.error || `Stream connection failed with HTTP ${res.status}`);
      }

      setCustomUrl("");
      await readScanStream(res.body, (event) => {
        processScanStreamEvent(event, setLiveLogs, setLiveProgress, setSelectedScan, fetchScansAndTargets);
      });
    } catch (err: unknown) {
      if (err instanceof Error && err.name === "AbortError") return;
      const message = err instanceof Error ? err.message : "Unknown streaming error";
      setStreamFailed(true);
      setScanError(message);
      setLiveLogs((prev) => [...prev, `[Fatal Error] ${message}`]);
    } finally {
      if (!streamController.signal.aborted) {
        setIsScanning(false);
      }
    }
  };

  const summary = getScanSummary(scans, isLoading, loadError, activeEngineCount);
  const streamPresentation = getStreamPresentation(streamFailed, liveProgress, streamSimulation);

  return (
    <div className="flex flex-col min-h-screen">
      <TopHeader
        title="Security Scan Orchestrator"
        description="Autonomous DAST execution logs, heuristic traces, and findings telemetry"
        glossaryKey="dast"
        onNewScanClick={canOperate ? () => setIsModalOpen(true) : undefined}
      />

      <div className="p-4 sm:p-6 space-y-6 flex-1">
        <div className="p-3 rounded-xl bg-navy-900/90 border border-brand-500/20 text-xs text-slate-300">
          <strong className="text-white">Active DAST &amp; OAST Policy:</strong> Select any registered target below to inspect its scan history, HTTP evidence traces, or trigger an authorized live probe.
        </div>
        {scanError && (
          <div role="alert" className="p-3.5 rounded-xl bg-rose-950/40 border border-rose-500/30 text-xs text-rose-300 flex items-center justify-between gap-3">
            <span>{scanError}</span>
            <Button size="sm" variant="outline" onClick={() => setScanError(null)} className="shrink-0">
              Dismiss
            </Button>
          </div>
        )}
        {loadError && (
          <div role="alert" className="p-3.5 rounded-xl bg-rose-950/40 border border-rose-500/30 text-xs text-rose-300 flex items-center justify-between gap-3">
            <span>{loadError}</span>
            <Button size="sm" variant="outline" onClick={() => { void fetchScansAndTargets(); }} disabled={isLoading}>
              Retry
            </Button>
          </div>
        )}
        {/* Metric Cards Row */}
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
          <Card>
            <CardContent className="p-5 flex items-center justify-between">
              <div>
                <span className="text-xs text-slate-400">Scan history entries</span>
                <div className="text-2xl font-bold text-white mt-1">{summary.count}</div>
              </div>
              <div className="w-10 h-10 rounded-lg bg-navy-800 flex items-center justify-center text-brand-400">
                <Radio className="w-5 h-5" />
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardContent className="p-5 flex items-center justify-between">
              <div>
                <span className="text-xs text-slate-400">Average Audit Duration</span>
                <div className="text-2xl font-bold text-slate-200 mt-1">{summary.averageDuration}</div>
              </div>
              <div className="w-10 h-10 rounded-lg bg-emerald-500/10 flex items-center justify-center text-emerald-400">
                <Clock className="w-5 h-5" />
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardContent className="p-5 flex items-center justify-between">
              <div>
                <span className="text-xs text-slate-400">DAST &amp; OAST Orchestrator</span>
                <div className="text-2xl font-bold text-emerald-400 mt-1">{summary.engines}</div>
              </div>
              <div className="w-10 h-10 rounded-lg bg-emerald-500/10 flex items-center justify-center text-emerald-400">
                <CheckCircle2 className="w-5 h-5" />
              </div>
            </CardContent>
          </Card>
        </div>

        {/* Live SSE Streaming Terminal (Active Run) */}
        {(isScanning || streamFailed) && (
          <Card className="border-brand-500 shadow-lg shadow-brand-500/10">
            <CardHeader className="bg-navy-950/80 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div className="flex items-center gap-3 min-w-0">
                <div className={`w-3 h-3 rounded-full ${streamPresentation.indicatorClass}`} />
                <div>
                  <CardTitle className="text-sm font-mono text-white flex items-center gap-2">
                    <Terminal className="w-4 h-4 text-brand-400" />
                    {streamPresentation.title}
                  </CardTitle>
                  <p className="text-[11px] text-slate-400 font-mono">
                    {streamPresentation.description}
                  </p>
                </div>
              </div>
              <div className="flex items-center gap-2">
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => handleCopyLogs(liveLogs)}
                  className="h-7 text-[11px] px-2.5 gap-1 text-slate-300"
                >
                  {copiedLogs ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                  <span>{copiedLogs ? "Copied" : "Copy Logs"}</span>
                </Button>
                <span className="px-2.5 py-1 rounded text-[11px] font-mono bg-brand-500/20 text-brand-300 border border-brand-500/30 animate-pulse">
                  {streamPresentation.badge}
                </span>
              </div>
            </CardHeader>
            {/* Progress Bar */}
            <div className="w-full bg-navy-950 h-1.5 overflow-hidden">
              <div
                className="bg-brand-500 h-full transition-all duration-300 ease-out"
                style={{ width: `${liveProgress}%` }}
              />
            </div>
            <CardContent className="p-4 bg-navy-950">
              <pre className="font-mono text-xs text-slate-300 space-y-1.5 overflow-x-auto max-h-64 leading-relaxed">
                {liveLogs.map((line, idx) => (
                  <div key={idx} className="flex items-start gap-2">
                    <span className="text-brand-500/60 select-none">{String(idx + 1).padStart(2, "0")}</span>
                    <span className={getLogLineClasses(line)}>
                      {line}
                    </span>
                  </div>
                ))}
              </pre>
            </CardContent>
          </Card>
        )}

        {/* Selected Scan Console (Historical or Completed) */}
        {!isScanning && !streamFailed && selectedScan && (
          <Card className="border-brand-500/30">
            <CardHeader className="bg-navy-950/60 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div className="flex items-center gap-3 min-w-0">
                <Terminal className="w-4 h-4 text-brand-400" />
                <div>
                  <CardTitle className="text-sm font-mono">
                    Scan Log Telemetry: {selectedScan.targetName} ({selectedScan.profile})
                  </CardTitle>
                  <p className="text-[11px] text-slate-400 font-mono">
                    ID: {selectedScan.id} • Duration: {formatDuration(selectedScan.durationSec)} • {selectedScan.status === "SIMULATED" ? "Sample only" : `Findings: ${selectedScan.findingsCount}`}
                  </p>
                </div>
              </div>
              <div className="flex items-center gap-2">
                {selectedScan.findingsCount > 0 && (
                  <Link
                    href={`/dashboard/vulnerabilities?targetId=${encodeURIComponent(selectedScan.targetId)}`}
                    className="inline-flex items-center justify-center min-h-[44px] sm:min-h-7 px-2.5 text-[11px] font-medium rounded-lg bg-navy-800 hover:bg-navy-700 text-slate-100 border border-navy-700 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-500/40"
                  >
                    View {selectedScan.findingsCount} Findings
                  </Link>
                )}
                {selectedScan.logs?.length > 0 && (
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => handleCopyLogs(selectedScan.logs)}
                    className="h-7 text-[11px] px-2.5 gap-1 text-slate-300"
                  >
                    {copiedLogs ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                    <span>{copiedLogs ? "Copied" : "Copy Logs"}</span>
                  </Button>
                )}
                <Badge variant={selectedScan.status === "COMPLETED" ? "success" : "warning"}>
                  {selectedScan.status}
                </Badge>
              </div>
            </CardHeader>
            <CardContent className="p-4 bg-navy-950">
              <pre className="font-mono text-xs text-slate-300 space-y-1 overflow-x-auto max-h-60 leading-relaxed">
                {selectedScan.logs?.length > 0 ? (
                  selectedScan.logs.map((line, idx) => (
                    <div key={idx} className="flex items-start gap-2">
                      <span className="text-slate-600 select-none">{String(idx + 1).padStart(2, "0")}</span>
                      <span className={getConsoleLogClasses(line)}>
                        {line}
                      </span>
                    </div>
                  ))
                ) : (
                  <div className="text-slate-500">No console output recorded for this run.</div>
                )}
              </pre>
            </CardContent>
          </Card>
        )}

        {/* Historical Scans Table */}
        <Card>
          <CardHeader>
            <div>
              <CardTitle>Historical Scan Executions</CardTitle>
              <p className="text-xs text-slate-400 mt-0.5">Click any record to inspect live telemetry output</p>
            </div>
            <Button size="sm" variant="outline" onClick={() => { void fetchScansAndTargets(); }} className="gap-1.5">
              <RefreshCw className="w-3.5 h-3.5" />
              <span>Refresh</span>
            </Button>
          </CardHeader>
          <CardContent className="p-0 overflow-x-auto">
            <table className="w-full text-left text-xs text-slate-300">
              <thead className="bg-navy-950 text-slate-400 border-b border-navy-800 uppercase tracking-wider text-[10px]">
                <tr>
                  <th className="py-3 px-5">Target Domain</th>
                  <th className="py-3 px-5">Scan Policy</th>
                  <th className="py-3 px-5">Status</th>
                  <th className="py-3 px-5">Findings Detected</th>
                  <th className="py-3 px-5">Duration</th>
                  <th className="py-3 px-5">Completed Date</th>
                  <th className="py-3 px-5 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-navy-800">
                {renderScanTableRows(isLoading, scans, selectedScan, (scan) => {
                  setSelectedScan(scan);
                  setStreamFailed(false);
                }, loadError)}
              </tbody>
            </table>
          </CardContent>
        </Card>
      </div>

      {/* New Scan Modal */}
      <Modal
        isOpen={isModalOpen}
        onClose={() => {
          setIsModalOpen(false);
          setModalError(null);
        }}
        title="Launch Autonomous Security Audit"
        description="Choose target and profile parameters to execute the scan suite."
      >
        <form onSubmit={handleLaunchScan} className="space-y-4">
          {modalError && (
            <div role="alert" className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300">
              {modalError}
            </div>
          )}
          <div className="space-y-1.5">
            <label htmlFor="scans-modal-target" className="text-xs font-medium text-slate-300">Monitored Target</label>
            <select
              id="scans-modal-target"
              value={selectedTargetId ?? ""}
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
              <label htmlFor="scans-modal-custom-url" className="text-xs font-medium text-slate-300">Custom Target URL</label>
              <input
                id="scans-modal-custom-url"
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
            <label className="text-xs font-medium text-slate-300">Audit Profile</label>
            <div className="grid grid-cols-2 gap-2 text-xs">
              <button
                type="button"
                onClick={() => setSelectedProfile("OWASP_TOP_10")}
                aria-pressed={selectedProfile === "OWASP_TOP_10"}
                className={`p-3 rounded-lg border text-left transition-all ${
                  selectedProfile === "OWASP_TOP_10"
                    ? "bg-brand-600/10 border-brand-500 text-white font-semibold"
                    : "bg-navy-950 border-navy-800 text-slate-400 hover:text-white"
                }`}
              >
                <div>OWASP Top 10</div>
                <div className="text-[10px] text-slate-400 font-normal mt-0.5">Injection, Auth & Secrets</div>
              </button>
              <button
                type="button"
                onClick={() => setSelectedProfile("FAST_RECON")}
                aria-pressed={selectedProfile === "FAST_RECON"}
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
                aria-pressed={selectedProfile === "FULL_DAST"}
                className={`p-3 rounded-lg border text-left transition-all ${
                  selectedProfile === "FULL_DAST"
                    ? "bg-brand-600/10 border-brand-500 text-white font-semibold"
                    : "bg-navy-950 border-navy-800 text-slate-400 hover:text-white"
                }`}
              >
                <div>Full DAST Suite</div>
                <div className="text-[10px] text-slate-400 font-normal mt-0.5">Deep crawl & perimeter probes</div>
              </button>
              <button
                type="button"
                onClick={() => setSelectedProfile("SSL_AUDIT")}
                aria-pressed={selectedProfile === "SSL_AUDIT"}
                className={`p-3 rounded-lg border text-left transition-all ${
                  selectedProfile === "SSL_AUDIT"
                    ? "bg-brand-600/10 border-brand-500 text-white font-semibold"
                    : "bg-navy-950 border-navy-800 text-slate-400 hover:text-white"
                }`}
              >
                <div>SSL / TLS Audit</div>
                <div className="text-[10px] text-slate-400 font-normal mt-0.5">Ciphers & downgrade defense</div>
              </button>
            </div>
          </div>

          <div className="space-y-1.5">
            <label className="text-xs font-medium text-slate-300">Execution Mode</label>
            <div className="grid grid-cols-2 gap-2 text-xs">
              <button
                type="button"
                onClick={() => setIsLiveProbe(false)}
                aria-pressed={!isLiveProbe}
                className={`p-2.5 rounded-lg border text-left transition-all ${
                  !isLiveProbe
                    ? "bg-brand-600/10 border-brand-500 text-white font-semibold"
                    : "bg-navy-950 border-navy-800 text-slate-400 hover:text-white"
                }`}
              >
                <div>Simulation Mode</div>
                <div className="text-[10px] text-slate-400 font-normal">Sample only — no posture changes</div>
              </button>
              <button
                type="button"
                onClick={() => setIsLiveProbe(true)}
                aria-pressed={isLiveProbe}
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
              onClick={() => setIsModalOpen(false)}
            >
              Cancel
            </Button>
            <Button type="submit" variant="primary" size="sm" isLoading={isScanning}>
              Start Audit Run
            </Button>
          </div>
        </form>
      </Modal>
    </div>
  );
}
