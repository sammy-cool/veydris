"use client";

import React, { useState, useEffect, Suspense } from "react";
import { useSearchParams } from "next/navigation";
import {
  Zap,
  Play,
  Gauge,
  ShieldCheck,
  ShieldAlert,
  Clock,
  Activity,
  Layers,
  CheckCircle2,
  AlertTriangle,
} from "lucide-react";
import {
  AreaChart,
  Area,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
} from "recharts";
import { TopHeader } from "@/components/layout/TopHeader";
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/Card";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { TargetDto } from "@/types";
import { StressTestResult } from "@/lib/stress/types";

function StressTestContent() {
  const searchParams = useSearchParams();
  const urlParam = searchParams.get("targetUrl") || searchParams.get("url") || "";

  const [targets, setTargets] = useState<TargetDto[]>([]);
  const [targetUrl, setTargetUrl] = useState(urlParam || "https://api.veydris.io");
  const [isCustomUrl, setIsCustomUrl] = useState(Boolean(urlParam));
  const [customUrl, setCustomUrl] = useState(urlParam);
  const [concurrency, setConcurrency] = useState(25);
  const [durationSec, setDurationSec] = useState(5);
  const [isLiveTraffic, setIsLiveTraffic] = useState(true);
  const [wafEvasion, setWafEvasion] = useState(true);
  const [isRunning, setIsRunning] = useState(false);
  const [result, setResult] = useState<StressTestResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    fetch("/api/targets")
      .then((res) => (res.ok ? res.json() : []))
      .then((data) => {
        const list = Array.isArray(data) ? data : [];
        setTargets(list);
        if (list.length > 0 && !urlParam) {
          setTargetUrl(list[0].url);
        }
      })
      .catch((err) => {
        console.error(err);
        setTargets([]);
      });
  }, [urlParam]);

  const handleRunSimulation = async (e: React.FormEvent) => {
    e.preventDefault();
    setIsRunning(true);
    setError(null);
    const activeTarget = (isCustomUrl ? customUrl : targetUrl).trim();
    if (!activeTarget) {
      setError("Target URL is required to execute traffic simulation.");
      setIsRunning(false);
      return;
    }

    try {
      const res = await fetch("/api/stress-test", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          targetUrl: activeTarget,
          concurrency,
          durationSec,
          mockMode: !isLiveTraffic,
          wafEvasion,
        }),
      });
      const data = await res.json();
      if (!res.ok || data.error) {
        setError(data.error || "Simulation failed to execute.");
        setResult(null);
        return;
      }
      if (!data.totalRequests || !data.latency || !data.statusCodes) {
        setError("Invalid response format received from stress simulation engine.");
        setResult(null);
        return;
      }
      setResult(data);
    } catch (err: any) {
      console.error("Traffic simulation error", err);
      setError(err.message || "Failed to connect to simulation engine.");
      setResult(null);
    } finally {
      setIsRunning(false);
    }
  };

  return (
    <div className="flex flex-col min-h-screen">
      <TopHeader
        title="Traffic Simulation & Stress Testing Engine"
        description="Autonomous burst concurrency load generator to evaluate DDoS resilience and WAF rate-limiting"
      />

      <div className="p-6 space-y-6 flex-1">
        {/* Simulation Configuration Card */}
        <Card className="border-brand-500/20">
          <CardHeader>
            <div>
              <CardTitle className="flex items-center gap-2">
                <Zap className="w-4 h-4 text-brand-400" />
                Burst Concurrency &amp; Load Parameters
              </CardTitle>
              <p className="text-xs text-slate-400 mt-0.5">
                Configure concurrent client workers and simulation duration to stress test target endpoints.
              </p>
            </div>
            <Badge variant="INFO">In-Process Engine</Badge>
          </CardHeader>
          <CardContent className="p-5">
            <form onSubmit={handleRunSimulation} className="space-y-6">
              <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
                {/* Target Selector */}
                <div className="space-y-1.5 md:col-span-1">
                  <label className="text-xs font-medium text-slate-300">Target Endpoint</label>
                  <select
                    value={isCustomUrl ? "CUSTOM" : targetUrl}
                    onChange={(e) => {
                      if (e.target.value === "CUSTOM") {
                        setIsCustomUrl(true);
                        if (!customUrl) setCustomUrl("https://");
                      } else {
                        setIsCustomUrl(false);
                        setTargetUrl(e.target.value);
                      }
                    }}
                    className="w-full h-10 px-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white focus:outline-none focus:border-brand-500"
                  >
                    {targets.map((t) => (
                      <option key={t.id} value={t.url}>
                        {t.name} ({t.url})
                      </option>
                    ))}
                    <option value="https://api.veydris.io">Default: https://api.veydris.io</option>
                    <option value="CUSTOM">Custom Endpoint URL...</option>
                  </select>
                  {isCustomUrl && (
                    <input
                      type="url"
                      required
                      value={customUrl}
                      onChange={(e) => setCustomUrl(e.target.value)}
                      placeholder="https://api.domain.com/v1"
                      className="w-full h-9 px-3 mt-1.5 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-brand-500 font-mono"
                    />
                  )}
                </div>

                {/* Concurrency Slider */}
                <div className="space-y-1.5 md:col-span-1">
                  <div className="flex items-center justify-between">
                    <label className="text-xs font-medium text-slate-300">
                      Concurrency Workers: <span className="text-brand-400 font-bold">{concurrency}</span>
                    </label>
                    <span className="text-[11px] text-slate-500">Max 100 Workers</span>
                  </div>
                  <input
                    type="range"
                    min="5"
                    max="100"
                    step="5"
                    value={concurrency}
                    onChange={(e) => setConcurrency(Number(e.target.value))}
                    className="w-full accent-brand-500 cursor-pointer h-2 bg-navy-950 rounded-lg"
                  />
                  <div className="flex justify-between text-[10px] text-slate-500">
                    <span>5 (Gentle)</span>
                    <span>50 (Moderate)</span>
                    <span>100 (High Stress)</span>
                  </div>
                </div>

                {/* Duration Buttons */}
                <div className="space-y-1.5 md:col-span-1">
                  <label className="text-xs font-medium text-slate-300">Simulation Window</label>
                  <div className="grid grid-cols-4 gap-2">
                    {[5, 10, 15, 30].map((sec) => (
                      <button
                        key={sec}
                        type="button"
                        onClick={() => setDurationSec(sec)}
                        className={`h-10 rounded-lg text-xs font-medium border transition-all ${
                          durationSec === sec
                            ? "bg-brand-600 border-brand-500 text-white font-semibold"
                            : "bg-navy-950 border-navy-800 text-slate-400 hover:text-white"
                        }`}
                      >
                        {sec}s
                      </button>
                    ))}
                  </div>
                </div>
              </div>

              {/* Traffic Mode Selector */}
              <div className="space-y-1.5 pt-1">
                <label className="text-xs font-medium text-slate-300">Traffic Generation Mode</label>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <button
                    type="button"
                    onClick={() => setIsLiveTraffic(false)}
                    className={`p-2.5 rounded-lg border text-left transition-all ${
                      !isLiveTraffic
                        ? "bg-brand-600/15 border-brand-500 text-white font-semibold"
                        : "bg-navy-950 border-navy-800 text-slate-400 hover:text-white"
                    }`}
                  >
                    <div className="text-xs">Calibrated Heuristic Simulation</div>
                    <div className="text-[10px] text-slate-400 font-normal">Calculates percentile curves & rate limits offline</div>
                  </button>
                  <button
                    type="button"
                    onClick={() => setIsLiveTraffic(true)}
                    className={`p-2.5 rounded-lg border text-left transition-all ${
                      isLiveTraffic
                        ? "bg-emerald-500/15 border-emerald-500 text-emerald-300 font-semibold"
                        : "bg-navy-950 border-navy-800 text-slate-400 hover:text-white"
                    }`}
                  >
                    <div className="text-xs">Live HTTP Concurrency Flood</div>
                    <div className="text-[10px] text-slate-400 font-normal">Dispatches real concurrent HTTP requests over the network</div>
                  </button>
                </div>
              </div>

              {/* WAF Evasion & Payload Encoding Mutation Toggle */}
              <div className="p-3 rounded-lg bg-navy-950 border border-navy-800 flex items-center justify-between gap-4">
                <div className="space-y-0.5">
                  <div className="text-xs font-semibold text-white flex items-center gap-1.5">
                    <ShieldCheck className="w-3.5 h-3.5 text-brand-400" />
                    <span>WAF Evasion &amp; Payload Encoding Mutations</span>
                  </div>
                  <p className="text-[11px] text-slate-400">
                    Probes perimeter inspection resilience against double-encoding (%2527), mixed-casing (uNiOn), loopback IP spoofing, and Unicode bypasses.
                  </p>
                </div>
                <label className="relative inline-flex items-center cursor-pointer shrink-0">
                  <input
                    type="checkbox"
                    checked={wafEvasion}
                    onChange={(e) => setWafEvasion(e.target.checked)}
                    className="sr-only peer"
                  />
                  <div className="w-9 h-5 bg-navy-800 peer-focus:outline-none rounded-full peer peer-checked:after:translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:border-slate-300 after:border after:rounded-full after:h-4 after:w-4 after:transition-all peer-checked:bg-brand-600"></div>
                </label>
              </div>

              <div className="flex items-center justify-between pt-2 border-t border-navy-800">
                <span className="text-xs text-slate-400">
                  Estimated Load: ~<strong className="text-white">{concurrency * 8 * durationSec}</strong> HTTP probes
                </span>
                <Button type="submit" variant="primary" size="md" isLoading={isRunning} className="gap-2">
                  <Play className="w-4 h-4 fill-current" />
                  <span>Execute Traffic Simulation</span>
                </Button>
              </div>
            </form>
          </CardContent>
        </Card>

        {/* Error Banner */}
        {error && (
          <div className="p-4 rounded-xl bg-rose-950/40 border border-rose-500/30 text-rose-300 text-xs flex items-center justify-between gap-3 animate-in fade-in">
            <div className="flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" />
              <span>{error}</span>
            </div>
            <Button
              size="sm"
              variant="outline"
              onClick={() => setError(null)}
              className="h-6 text-[10px] border-rose-500/30 text-rose-300 hover:text-white"
            >
              Dismiss
            </Button>
          </div>
        )}

        {/* Live Simulation Results Section */}
        {result && result.totalRequests !== undefined && result.latency && (
          <div className="space-y-6">
            {/* KPI Metrics */}
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
              <Card>
                <CardContent className="p-5 flex items-center justify-between">
                  <div>
                    <span className="text-xs text-slate-400">Total Probes Fired</span>
                    <div className="text-2xl font-bold text-white mt-1">
                      {(result.totalRequests ?? 0).toLocaleString()}
                    </div>
                    <div className="text-[11px] text-slate-400">
                      in {Math.round((result.durationMs || 0) / 1000)} seconds
                    </div>
                  </div>
                  <div className="w-10 h-10 rounded-lg bg-navy-800 flex items-center justify-center text-brand-400">
                    <Activity className="w-5 h-5" />
                  </div>
                </CardContent>
              </Card>

              <Card>
                <CardContent className="p-5 flex items-center justify-between">
                  <div>
                    <span className="text-xs text-slate-400">Effective Throughput</span>
                    <div className="text-2xl font-bold text-brand-400 mt-1">
                      {result.rps ?? 0} <span className="text-xs text-slate-400 font-normal">req/sec</span>
                    </div>
                    <div className="text-[11px] text-emerald-400 font-medium">
                      Continuous worker stream
                    </div>
                  </div>
                  <div className="w-10 h-10 rounded-lg bg-brand-500/10 flex items-center justify-center text-brand-400">
                    <Gauge className="w-5 h-5" />
                  </div>
                </CardContent>
              </Card>

              <Card>
                <CardContent className="p-5 flex items-center justify-between">
                  <div>
                    <span className="text-xs text-slate-400">P95 Latency Threshold</span>
                    <div className="text-2xl font-bold text-amber-400 mt-1">
                      {result.latency?.p95 ?? 0}ms
                    </div>
                    <div className="text-[11px] text-slate-400">
                      P50: {result.latency?.p50 ?? 0}ms • Min: {result.latency?.min ?? 0}ms
                    </div>
                  </div>
                  <div className="w-10 h-10 rounded-lg bg-amber-500/10 flex items-center justify-center text-amber-400">
                    <Clock className="w-5 h-5" />
                  </div>
                </CardContent>
              </Card>

              <Card>
                <CardContent className="p-5 flex items-center justify-between">
                  <div>
                    <span className="text-xs text-slate-400">Rate Limiting &amp; Defense</span>
                    <div className="mt-1">
                      {(result.statusCodes?.wafMitigated403 ?? 0) > 0 ? (
                        <span className="text-sm font-bold text-emerald-400 flex items-center gap-1.5">
                          <ShieldCheck className="w-4 h-4" />
                          WAF Bot Shield Active
                        </span>
                      ) : result.rateLimitEnforced ? (
                        <span className="text-sm font-bold text-emerald-400 flex items-center gap-1.5">
                          <ShieldCheck className="w-4 h-4" />
                          WAF Defending (429 Active)
                        </span>
                      ) : (
                        <span className="text-sm font-bold text-amber-400 flex items-center gap-1.5">
                          <AlertTriangle className="w-4 h-4" />
                          Unrestricted (High Risk)
                        </span>
                      )}
                    </div>
                    <div className="text-[11px] text-slate-400 mt-0.5">
                      {(result.statusCodes?.wafMitigated403 ?? 0) > 0
                        ? `${result.statusCodes?.wafMitigated403} requests mitigated at edge`
                        : `${result.statusCodes?.throttled429 ?? 0} requests throttled`}
                    </div>
                  </div>
                  <div
                    className={`w-10 h-10 rounded-lg flex items-center justify-center ${
                      result.rateLimitEnforced
                        ? "bg-emerald-500/10 text-emerald-400"
                        : "bg-amber-500/10 text-amber-400"
                    }`}
                  >
                    <Layers className="w-5 h-5" />
                  </div>
                </CardContent>
              </Card>
            </div>

            {/* Edge Defense Verification Banner */}
            {result.defenseDetails && (
              <div className="p-4 rounded-xl bg-brand-950/40 border border-brand-500/30 flex items-start gap-3">
                <ShieldCheck className="w-5 h-5 text-brand-400 flex-shrink-0 mt-0.5" />
                <div>
                  <div className="text-xs font-semibold text-brand-300">
                    Perimeter Defense Verification: {result.defenseType || "Edge WAF Active"}
                  </div>
                  <p className="text-xs text-slate-300 mt-0.5 leading-relaxed">
                    {result.defenseDetails}
                  </p>
                </div>
              </div>
            )}

            {/* Throughput & Latency Timeline Chart */}
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
              <Card className="lg:col-span-2">
                <CardHeader>
                  <div>
                    <CardTitle>Throughput &amp; P95 Latency Trajectory</CardTitle>
                    <p className="text-xs text-slate-400 mt-0.5">Second-by-second stress curve during burst load</p>
                  </div>
                  <Badge variant="INFO">{result.concurrency} Concurrent Workers</Badge>
                </CardHeader>
                <CardContent className="p-5">
                  <div className="h-64 w-full">
                    <ResponsiveContainer width="100%" height="100%">
                      <AreaChart data={result.timeline} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                        <defs>
                          <linearGradient id="rpsGrad" x1="0" y1="0" x2="0" y2="1">
                            <stop offset="5%" stopColor="#3b82f6" stopOpacity={0.4} />
                            <stop offset="95%" stopColor="#3b82f6" stopOpacity={0.0} />
                          </linearGradient>
                        </defs>
                        <XAxis dataKey="second" stroke="#64748b" fontSize={11} tickFormatter={(s) => `${s}s`} />
                        <YAxis stroke="#64748b" fontSize={11} />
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
                          dataKey="rps"
                          name="Requests/sec"
                          stroke="#3b82f6"
                          strokeWidth={2}
                          fillOpacity={1}
                          fill="url(#rpsGrad)"
                        />
                      </AreaChart>
                    </ResponsiveContainer>
                  </div>
                </CardContent>
              </Card>

              {/* Status Code Breakdown Card */}
              <Card>
                <CardHeader>
                  <div>
                    <CardTitle>HTTP Response Codes</CardTitle>
                    <p className="text-xs text-slate-400 mt-0.5">Distribution across status codes</p>
                  </div>
                </CardHeader>
                <CardContent className="p-5 space-y-4">
                  <div className="space-y-3">
                    <div>
                      <div className="flex justify-between text-xs text-slate-300 mb-1">
                        <span className="flex items-center gap-1.5">
                          <span className="w-2.5 h-2.5 rounded-full bg-emerald-500" />
                          2xx Success
                        </span>
                        <span className="font-mono font-bold text-white">
                          {result.statusCodes?.success2xx ?? 0}
                        </span>
                      </div>
                      <div className="w-full bg-navy-950 h-2 rounded-full overflow-hidden">
                        <div
                          className="bg-emerald-500 h-full rounded-full transition-all duration-500"
                          style={{
                            width: `${Math.round(((result.statusCodes?.success2xx ?? 0) / Math.max(1, result.totalRequests || 1)) * 100)}%`,
                          }}
                        />
                      </div>
                    </div>

                    {(result.statusCodes?.wafMitigated403 ?? 0) > 0 && (
                      <div>
                        <div className="flex justify-between text-xs text-slate-300 mb-1">
                          <span className="flex items-center gap-1.5">
                            <span className="w-2.5 h-2.5 rounded-full bg-indigo-500" />
                            WAF Challenge / Bot Shield
                          </span>
                          <span className="font-mono font-bold text-white">
                            {result.statusCodes?.wafMitigated403 ?? 0}
                          </span>
                        </div>
                        <div className="w-full bg-navy-950 h-2 rounded-full overflow-hidden">
                          <div
                            className="bg-indigo-500 h-full rounded-full transition-all duration-500"
                            style={{
                              width: `${Math.round(((result.statusCodes?.wafMitigated403 ?? 0) / Math.max(1, result.totalRequests || 1)) * 100)}%`,
                            }}
                          />
                        </div>
                      </div>
                    )}

                    <div>
                      <div className="flex justify-between text-xs text-slate-300 mb-1">
                        <span className="flex items-center gap-1.5">
                          <span className="w-2.5 h-2.5 rounded-full bg-orange-500" />
                          429 Rate-Limited (Throttled)
                        </span>
                        <span className="font-mono font-bold text-white">
                          {result.statusCodes?.throttled429 ?? 0}
                        </span>
                      </div>
                      <div className="w-full bg-navy-950 h-2 rounded-full overflow-hidden">
                        <div
                          className="bg-orange-500 h-full rounded-full transition-all duration-500"
                          style={{
                            width: `${Math.round(((result.statusCodes?.throttled429 ?? 0) / Math.max(1, result.totalRequests || 1)) * 100)}%`,
                          }}
                        />
                      </div>
                    </div>

                    {(result.statusCodes?.clientError4xx ?? 0) > 0 && (
                      <div>
                        <div className="flex justify-between text-xs text-slate-300 mb-1">
                          <span className="flex items-center gap-1.5">
                            <span className="w-2.5 h-2.5 rounded-full bg-amber-500" />
                            4xx Client Errors
                          </span>
                          <span className="font-mono font-bold text-white">
                            {result.statusCodes?.clientError4xx ?? 0}
                          </span>
                        </div>
                        <div className="w-full bg-navy-950 h-2 rounded-full overflow-hidden">
                          <div
                            className="bg-amber-500 h-full rounded-full transition-all duration-500"
                            style={{
                              width: `${Math.round(((result.statusCodes?.clientError4xx ?? 0) / Math.max(1, result.totalRequests || 1)) * 100)}%`,
                            }}
                          />
                        </div>
                      </div>
                    )}

                    <div>
                      <div className="flex justify-between text-xs text-slate-300 mb-1">
                        <span className="flex items-center gap-1.5">
                          <span className="w-2.5 h-2.5 rounded-full bg-red-500" />
                          5xx Server Errors
                        </span>
                        <span className="font-mono font-bold text-white">
                          {result.statusCodes?.serverError5xx ?? 0}
                        </span>
                      </div>
                      <div className="w-full bg-navy-950 h-2 rounded-full overflow-hidden">
                        <div
                          className="bg-red-500 h-full rounded-full transition-all duration-500"
                          style={{
                            width: `${Math.round(((result.statusCodes?.serverError5xx ?? 0) / Math.max(1, result.totalRequests || 1)) * 100)}%`,
                          }}
                        />
                      </div>
                    </div>

                    {(result.statusCodes?.timeouts ?? 0) > 0 && (
                      <div>
                        <div className="flex justify-between text-xs text-slate-300 mb-1">
                          <span className="flex items-center gap-1.5">
                            <span className="w-2.5 h-2.5 rounded-full bg-slate-500" />
                            Timeouts / Network Drops
                          </span>
                          <span className="font-mono font-bold text-white">
                            {result.statusCodes?.timeouts ?? 0}
                          </span>
                        </div>
                        <div className="w-full bg-navy-950 h-2 rounded-full overflow-hidden">
                          <div
                            className="bg-slate-500 h-full rounded-full transition-all duration-500"
                            style={{
                              width: `${Math.round(((result.statusCodes?.timeouts ?? 0) / Math.max(1, result.totalRequests || 1)) * 100)}%`,
                            }}
                          />
                        </div>
                      </div>
                    )}
                  </div>

                  <div className="pt-3 border-t border-navy-800 text-xs text-slate-400 space-y-1">
                    <div className="flex justify-between">
                      <span>Max Observed Latency:</span>
                      <span className="font-mono text-white">{result.latency?.max ?? 0}ms</span>
                    </div>
                    <div className="flex justify-between">
                      <span>Average Latency:</span>
                      <span className="font-mono text-white">{result.latency?.avg ?? 0}ms</span>
                    </div>
                  </div>
                </CardContent>
              </Card>
            </div>

            {/* WAF Evasion & Payload Encoding Resilience Matrix */}
            {result.wafEvasionProbes && result.wafEvasionProbes.length > 0 && (
              <Card>
                <CardHeader className="flex items-center justify-between">
                  <div>
                    <CardTitle className="flex items-center gap-2">
                      <ShieldCheck className="w-4 h-4 text-emerald-400" />
                      WAF Evasion &amp; Payload Encoding Resilience Matrix
                    </CardTitle>
                    <p className="text-xs text-slate-400 mt-0.5">
                      Empirical evaluation of perimeter WAF inspection depth against advanced encoding mutations and spoofing techniques.
                    </p>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="text-xs text-slate-400">Resilience Score:</span>
                    <Badge
                      variant={
                        (result.wafResilienceScore || 0) >= 80
                          ? "success"
                          : (result.wafResilienceScore || 0) >= 50
                          ? "warning"
                          : "danger"
                      }
                    >
                      {result.wafResilienceScore}% Resilience ({result.wafEvasionProbes.filter((p) => p.blocked).length}/{result.wafEvasionProbes.length} Blocked)
                    </Badge>
                  </div>
                </CardHeader>
                <CardContent className="p-0 overflow-x-auto">
                  <table className="w-full text-left text-xs text-slate-300">
                    <thead className="bg-navy-950 text-slate-400 border-b border-navy-800 uppercase tracking-wider text-[10px]">
                      <tr>
                        <th className="py-3 px-5">Evasion Technique</th>
                        <th className="py-3 px-5">Mutated Payload Signature</th>
                        <th className="py-3 px-5">Status Code</th>
                        <th className="py-3 px-5">Latency</th>
                        <th className="py-3 px-5 text-right">WAF Inspection Verdict</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-navy-800">
                      {result.wafEvasionProbes.map((probe) => (
                        <tr key={probe.id} className="hover:bg-navy-850/50 transition-colors">
                          <td className="py-3.5 px-5">
                            <div className="font-semibold text-white">{probe.technique}</div>
                            <div className="text-[11px] text-slate-400 mt-0.5">{probe.description}</div>
                          </td>
                          <td className="py-3.5 px-5 font-mono text-[11px] text-slate-300 max-w-xs truncate">
                            <code className="bg-navy-950 px-1.5 py-0.5 rounded border border-navy-800 text-amber-300">
                              {probe.mutation}
                            </code>
                            {probe.headerOverrides && (
                              <div className="text-[10px] text-brand-300 mt-1">
                                {Object.entries(probe.headerOverrides).map(([k, v]) => `${k}: ${v}`).join(" | ")}
                              </div>
                            )}
                          </td>
                          <td className="py-3.5 px-5 font-mono font-bold">
                            <span
                              className={
                                probe.statusCode === 403 || probe.statusCode === 429
                                  ? "text-emerald-400"
                                  : probe.statusCode >= 500
                                  ? "text-red-400"
                                  : "text-amber-400"
                              }
                            >
                              HTTP {probe.statusCode}
                            </span>
                          </td>
                          <td className="py-3.5 px-5 font-mono text-slate-400">
                            {probe.latencyMs}ms
                          </td>
                          <td className="py-3.5 px-5 text-right">
                            {probe.blocked ? (
                              <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded text-[11px] font-semibold bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
                                <CheckCircle2 className="w-3.5 h-3.5" />
                                <span>Blocked (Protected)</span>
                              </span>
                            ) : (
                              <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded text-[11px] font-semibold bg-red-500/10 text-red-400 border border-red-500/20">
                                <AlertTriangle className="w-3.5 h-3.5" />
                                <span>Bypassed (Perimeter Gap)</span>
                              </span>
                            )}
                            {probe.mitigationRule && (
                              <div className="text-[10px] font-mono text-slate-400 mt-1 truncate">
                                {probe.mitigationRule}
                              </div>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </CardContent>
              </Card>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

export default function StressTestPage() {
  return (
    <Suspense fallback={<div className="p-6 text-xs text-slate-500">Loading stress engine...</div>}>
      <StressTestContent />
    </Suspense>
  );
}
