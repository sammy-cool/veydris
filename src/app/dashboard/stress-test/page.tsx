"use client";

import React, { useState, useEffect, Suspense } from "react";
import { useSearchParams } from "next/navigation";
import {
  Zap,
  Play,
  Gauge,
  ShieldCheck,
  Clock,
  Activity,
  Layers,
  CheckCircle2,
  AlertTriangle,
  Download,
  ChevronDown,
  ChevronUp,
  Cpu,
  TrendingUp,
  Sliders,
  Globe,
  Flame,
  GitCompare,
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
import { BRAND } from "@/config/brand";
import { useCurrentUser } from "@/hooks/useCurrentUser";
import { isOperatorOrAdmin } from "@/config/rbac";
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/Card";
import { WidgetErrorBoundary } from "@/components/ui/WidgetErrorBoundary";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { TargetDto } from "@/types";
import {
  StressTestResult,
  TrafficPattern,
  AdvancedAttackVector,
  GeoRegion,
} from "@/lib/stress/types";
import { exportResilienceDossierMarkdown } from "@/lib/stress/dossierExport";
import { ErrorBudgetCard } from "@/components/stress/ErrorBudgetCard";
import { AutoscalingCooldownCard } from "@/components/stress/AutoscalingCooldownCard";
import { CanaryComparisonCard } from "@/components/stress/CanaryComparisonCard";
import { TelemetryLogsViewer } from "@/components/stress/TelemetryLogsViewer";
import { CyberThreatScorecardCard } from "@/components/stress/CyberThreatScorecardCard";

function getDefenseStatus(waf403: number, rateLimitEnforced: boolean) {
  if (waf403 > 0) {
    return {
      text: "WAF Bot Shield Active",
      classes: "text-sm font-bold text-emerald-400 flex items-center gap-1.5",
      isSafe: true,
    };
  }
  if (rateLimitEnforced) {
    return {
      text: "WAF Defending (429 Active)",
      classes: "text-sm font-bold text-emerald-400 flex items-center gap-1.5",
      isSafe: true,
    };
  }
  return {
    text: "Unrestricted (High Risk)",
    classes: "text-sm font-bold text-amber-400 flex items-center gap-1.5",
    isSafe: false,
  };
}

function getResilienceBadgeVariant(score: number): "success" | "warning" | "danger" {
  if (score >= 80) return "success";
  if (score >= 50) return "warning";
  return "danger";
}

function getProbeStatusClass(code: number): string {
  if (code === 403 || code === 429) return "text-emerald-400";
  if (code >= 500) return "text-red-400";
  return "text-amber-400";
}

function getCapacityGradeBadge(grade: string) {
  switch (grade) {
    case "A+":
      return "bg-emerald-500/20 text-emerald-400 border-emerald-500/40";
    case "A":
      return "bg-brand-500/20 text-brand-400 border-brand-500/40";
    case "B":
      return "bg-sky-500/20 text-sky-400 border-sky-500/40";
    case "C":
      return "bg-amber-500/20 text-amber-400 border-amber-500/40";
    case "D":
      return "bg-orange-500/20 text-orange-400 border-orange-500/40";
    case "F":
    default:
      return "bg-rose-500/20 text-rose-400 border-rose-500/40";
  }
}

const TRAFFIC_PATTERNS: {
  id: TrafficPattern;
  name: string;
  tagline: string;
  description: string;
}[] = [
  {
    id: "CONSTANT_LOAD",
    name: "Constant Sustained",
    tagline: "Baseline throughput",
    description: "Even distribution of concurrent workers across the simulation window.",
  },
  {
    id: "SPIKE_BURST",
    name: "Spike Surge",
    tagline: "3x Surge at midpoint",
    description: "Evaluates buffer resilience and autoscaling recovery during sudden peak bursts.",
  },
  {
    id: "STEP_RAMP_UP",
    name: "Staircase Ramp-Up",
    tagline: "20% → 100% staged load",
    description: "Discovers exact breaking point (knee of the curve) and socket saturation.",
  },
  {
    id: "CHAOS_JITTER",
    name: "Chaos Jitter",
    tagline: "Poisson random intervals",
    description: "Simulates uncoordinated botnets, flash-crowds, and real-world micro-bursts.",
  },
];

const ATTACK_VECTORS: {
  id: AdvancedAttackVector;
  name: string;
  tagline: string;
  description: string;
}[] = [
  {
    id: "SQLI_INJECTION_FLOOD",
    name: "SQLi Injection Storm",
    tagline: "Live SQL injection probes",
    description: "Multi-vector SQL syntax injections (Union, Blind Time-Delay, Error-based) to verify WAF filtering & ORM safety.",
  },
  {
    id: "XSS_POLYGLOT_STORM",
    name: "XSS & Polyglot Flood",
    tagline: "Context escape & script tags",
    description: "Dispatches script tags, SVG onload, and polyglot context-escapes to test CSP policies and input sanitizers.",
  },
  {
    id: "BRUTE_FORCE_CREDENTIAL_STUFFING",
    name: "Credential Stuffing & Brute Force",
    tagline: "High-velocity auth attacks",
    description: "Rapid dictionary brute force with rotating scanner User-Agents (Hydra, sqlmap) to trigger 429 rate limiters.",
  },
  {
    id: "PORT_SCAN_RECON_FLOOD",
    name: "Port Scan Recon Sweep",
    tagline: "TCP discovery & service probe",
    description: "Reconnaissance scan across web, database, and admin ports (8080, 5432, 6379) to uncover exposed perimeter assets.",
  },
  {
    id: "CACHE_BUST_ORIGIN",
    name: "Cache-Busting Origin Penetration",
    tagline: "Bypasses CDN Edge cache",
    description: "Injects high-entropy query parameters (?_cb=uuid) and Pragma headers to force origin penetration.",
  },
  {
    id: "SLOWLORIS_CONNECTION_DRAIN",
    name: "Slowloris Connection Drain",
    tagline: "Thread & TCP socket exhaustion",
    description: "Slow-drip partial headers and delayed bodies to exhaust server connection pools and worker threads.",
  },
  {
    id: "HTTP2_RAPID_RESET_EMULATION",
    name: "HTTP/2 Rapid Reset Emulation",
    tagline: "CVE-2023-44487 stream reset",
    description: "Emulates high-velocity stream multiplexing and RST_STREAM resets to overwhelm protocol state engines.",
  },
  {
    id: "STANDARD_FLOOD",
    name: "Standard L7 Volumetric",
    tagline: "High-frequency concurrency",
    description: "Standard HTTP requests distributed evenly across concurrent worker routines.",
  },
];

const GEO_REGIONS: {
  id: GeoRegion;
  name: string;
  rtt: string;
}[] = [
  { id: "GLOBAL_MIX", name: "Global Mesh (Weighted)", rtt: "~65ms avg" },
  { id: "US_EAST", name: "US East (N. Virginia)", rtt: "22ms RTT" },
  { id: "EU_WEST", name: "EU West (Frankfurt)", rtt: "82ms RTT" },
  { id: "AP_SOUTH", name: "AP South (Mumbai)", rtt: "152ms RTT" },
];

const TARGET_SLAS = [
  { value: 99.0, label: "99.0% SLA (Standard Non-Critical)" },
  { value: 99.9, label: "99.9% SLA (Three Nines - Production Tier)" },
  { value: 99.99, label: "99.99% SLA (Four Nines - High Availability)" },
];

function StressTestContent() {
  const sessionUser = useCurrentUser();
  const canOperate = isOperatorOrAdmin(sessionUser.role);
  const searchParams = useSearchParams();
  const urlParam = searchParams.get("targetUrl") || searchParams.get("url") || "";

  const [targets, setTargets] = useState<TargetDto[]>([]);
  const [targetUrl, setTargetUrl] = useState(urlParam || BRAND.productionUrl);
  const [isCustomUrl, setIsCustomUrl] = useState(Boolean(urlParam));
  const [customUrl, setCustomUrl] = useState(urlParam);
  const [concurrency, setConcurrency] = useState(25);
  const [durationSec, setDurationSec] = useState(5);
  const [trafficPattern, setTrafficPattern] = useState<TrafficPattern>("CONSTANT_LOAD");
  const [attackVector, setAttackVector] = useState<AdvancedAttackVector>("STANDARD_FLOOD");
  const [geoRegion, setGeoRegion] = useState<GeoRegion>("GLOBAL_MIX");
  const [targetSla, setTargetSla] = useState(99.9);
  const [baselineResult, setBaselineResult] = useState<StressTestResult | null>(null);
  const [isLiveTraffic, setIsLiveTraffic] = useState(true);
  const [wafEvasion, setWafEvasion] = useState(true);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [httpMethod, setHttpMethod] = useState<"GET" | "POST" | "HEAD">("GET");
  const [customHeaders, setCustomHeaders] = useState("");
  const [customPayload, setCustomPayload] = useState("");
  const [isRunning, setIsRunning] = useState(false);
  const [result, setResult] = useState<StressTestResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    fetch("/api/targets", { signal: controller.signal })
      .then(async (res) => {
        if (res.status === 401) {
          window.location.assign("/login");
          return null;
        }
        if (!res.ok) {
          const errData = await res.json().catch(() => null);
          throw new Error(errData?.error || `Failed to load targets (HTTP ${res.status}).`);
        }
        return res.json().catch(() => []);
      })
      .then((data) => {
        if (!data) return;
        const list = Array.isArray(data) ? data : [];
        setTargets(list);
        if (list.length > 0 && !urlParam) {
          setTargetUrl(list[0].url);
        }
      })
      .catch((err) => {
        if (err instanceof Error && err.name === "AbortError") return;
        setError(err instanceof Error ? err.message : "Failed to load targets inventory.");
        setTargets([]);
      });
    return () => controller.abort();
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

    let parsedHeaders: Record<string, string> | undefined = undefined;
    if (customHeaders.trim()) {
      try {
        parsedHeaders = JSON.parse(customHeaders);
      } catch {
        setError("Invalid JSON format in Custom Headers. Please provide valid JSON.");
        setIsRunning(false);
        return;
      }
    }

    try {
      const res = await fetch("/api/stress-test", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          targetUrl: activeTarget,
          concurrency,
          durationSec,
          trafficPattern,
          attackVector,
          geoRegion,
          targetSla,
          httpMethod,
          headers: parsedHeaders,
          payload: customPayload.trim() || undefined,
          mockMode: !isLiveTraffic,
          wafEvasion,
          baselineResult: baselineResult || undefined,
        }),
      });
      if (res.status === 401) {
        window.location.assign("/login");
        return;
      }
      const data = await res.json().catch(() => null);
      if (!res.ok || data?.error) {
        setError(data?.error || `Simulation failed to execute (HTTP ${res.status}).`);
        setResult(null);
        return;
      }
      if (data.totalRequests === undefined || !data.latency || !data.statusCodes) {
        setError("Invalid response format received from stress simulation engine.");
        setResult(null);
        return;
      }
      setResult(data);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : "Failed to connect to simulation engine.";
      setError(msg);
      setResult(null);
    } finally {
      setIsRunning(false);
    }
  };

  const handleDownloadDossier = () => {
    if (!result) return;
    const markdown = exportResilienceDossierMarkdown(result);
    const blob = new Blob([markdown], { type: "text/markdown;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.setAttribute("download", `veydris-resilience-dossier-${Date.now()}.md`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  return (
    <div className="flex flex-col min-h-screen">
      <TopHeader
        title="Cyber Attack & Threat Simulation Engine (BAS & Chaos)"
        description="Autonomous Breach & Attack Simulation (BAS) engine: Live SQL Injection, XSS Polyglot storms, Brute Force attacks, and Port Recon to test WAF rules and perimeter resilience"
        glossaryKey="bas"
      />

      <div className="p-4 sm:p-6 space-y-6 flex-1">
        <div className="p-3 rounded-xl bg-amber-950/25 border border-amber-500/25 text-xs text-slate-300">
          <strong className="text-amber-300">Authorized Target Safety Notice:</strong> Live traffic bursts are server-capped (max 100 concurrent workers / 60s) and SSRF-filtered. Execute only against endpoints you own or hold permission to test.
        </div>
        {/* Simulation Configuration Card */}
        <Card className="border-brand-500/20">
          <CardHeader>
            <div>
              <CardTitle className="flex items-center gap-2">
                <Zap className="w-4 h-4 text-brand-400" />
                Cyber Threat Vector &amp; Adversary Emulation Parameters
              </CardTitle>
              <p className="text-xs text-slate-400 mt-0.5">
                Simulate active exploits (SQLi, XSS, Brute Force, Port Sweeps) or volumetric DoS floods to validate WAF defenses and incident detection.
              </p>
            </div>
            <Badge variant="INFO">Breach &amp; Attack Simulation (BAS)</Badge>
          </CardHeader>
          <CardContent className="p-4 sm:p-5">
            <form onSubmit={handleRunSimulation} className="space-y-6">
              <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
                {/* Target Selector */}
                <div className="space-y-1.5 md:col-span-1">
                  <label htmlFor="stress-target-select" className="text-xs font-medium text-slate-300">
                    Target Endpoint
                  </label>
                  <select
                    id="stress-target-select"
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
                    <option value={BRAND.productionUrl}>Default: {BRAND.productionUrl}</option>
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
                    <label htmlFor="stress-concurrency-range" className="text-xs font-medium text-slate-300">
                      Concurrency Workers: <span className="text-brand-400 font-bold">{concurrency}</span>
                    </label>
                    <span className="text-[11px] text-slate-500">Max 100 Workers</span>
                  </div>
                  <input
                    id="stress-concurrency-range"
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

              {/* Traffic Pattern Selector */}
              <div className="space-y-2">
                <label className="text-xs font-medium text-slate-300 flex items-center gap-1.5">
                  <TrendingUp className="w-3.5 h-3.5 text-brand-400" />
                  Traffic Generation Profile (Pattern)
                </label>
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
                  {TRAFFIC_PATTERNS.map((p) => {
                    const isSelected = trafficPattern === p.id;
                    return (
                      <button
                        key={p.id}
                        type="button"
                        onClick={() => setTrafficPattern(p.id)}
                        className={`p-3 rounded-lg border text-left transition-all ${
                          isSelected
                            ? "bg-brand-500/15 border-brand-500 text-white shadow-sm ring-1 ring-brand-500/30"
                            : "bg-navy-950 border-navy-800 text-slate-400 hover:text-white hover:border-navy-700"
                        }`}
                      >
                        <div className="text-xs font-semibold text-white flex items-center justify-between">
                          <span>{p.name}</span>
                          {isSelected && <CheckCircle2 className="w-3.5 h-3.5 text-brand-400" />}
                        </div>
                        <div className="text-[10px] text-brand-400 font-medium mt-0.5">{p.tagline}</div>
                        <div className="text-[11px] text-slate-400 mt-1 line-clamp-2 leading-tight">
                          {p.description}
                        </div>
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Layer 7 Attack Vector Selector */}
              <div className="space-y-2">
                <label className="text-xs font-medium text-slate-300 flex items-center gap-1.5">
                  <Flame className="w-3.5 h-3.5 text-orange-400" />
                  Layer 7 DDoS &amp; Origin Penetration Vector
                </label>
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
                  {ATTACK_VECTORS.map((v) => {
                    const isSelected = attackVector === v.id;
                    return (
                      <button
                        key={v.id}
                        type="button"
                        onClick={() => setAttackVector(v.id)}
                        className={`p-3 rounded-lg border text-left transition-all ${
                          isSelected
                            ? "bg-orange-500/15 border-orange-500 text-white shadow-sm ring-1 ring-orange-500/30"
                            : "bg-navy-950 border-navy-800 text-slate-400 hover:text-white hover:border-navy-700"
                        }`}
                      >
                        <div className="text-xs font-semibold text-white flex items-center justify-between">
                          <span>{v.name}</span>
                          {isSelected && <CheckCircle2 className="w-3.5 h-3.5 text-orange-400" />}
                        </div>
                        <div className="text-[10px] text-orange-400 font-medium mt-0.5">{v.tagline}</div>
                        <div className="text-[11px] text-slate-400 mt-1 line-clamp-2 leading-tight">
                          {v.description}
                        </div>
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Geo Origin & Target SLA Row */}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-slate-300 flex items-center gap-1.5">
                    <Globe className="w-3.5 h-3.5 text-sky-400" />
                    Simulated Geo-Origin Latency Mesh
                  </label>
                  <select
                    value={geoRegion}
                    onChange={(e) => setGeoRegion(e.target.value as GeoRegion)}
                    className="w-full h-10 px-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white focus:outline-none focus:border-brand-500"
                  >
                    {GEO_REGIONS.map((g) => (
                      <option key={g.id} value={g.id}>
                        {g.name} ({g.rtt})
                      </option>
                    ))}
                  </select>
                </div>

                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-slate-300 flex items-center gap-1.5">
                    <Clock className="w-3.5 h-3.5 text-emerald-400" />
                    Target SLO / SLA Threshold (Google SRE Model)
                  </label>
                  <select
                    value={targetSla}
                    onChange={(e) => setTargetSla(Number(e.target.value))}
                    className="w-full h-10 px-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white focus:outline-none focus:border-brand-500"
                  >
                    {TARGET_SLAS.map((s) => (
                      <option key={s.value} value={s.value}>
                        {s.label}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              {/* Traffic Mode Selector */}
              <div className="space-y-1.5 pt-1">
                <label className="text-xs font-medium text-slate-300">Execution Mode</label>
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

              {/* Advanced HTTP Accordion Toggle */}
              <div className="border border-navy-800 rounded-lg overflow-hidden bg-navy-950/60">
                <button
                  type="button"
                  onClick={() => setShowAdvanced(!showAdvanced)}
                  className="w-full px-4 py-2.5 flex items-center justify-between text-xs font-medium text-slate-300 hover:text-white transition-colors"
                >
                  <div className="flex items-center gap-2">
                    <Sliders className="w-3.5 h-3.5 text-brand-400" />
                    <span>Advanced HTTP Method &amp; Custom Payload Parameters</span>
                  </div>
                  {showAdvanced ? (
                    <ChevronUp className="w-4 h-4 text-slate-400" />
                  ) : (
                    <ChevronDown className="w-4 h-4 text-slate-400" />
                  )}
                </button>

                {showAdvanced && (
                  <div className="p-4 border-t border-navy-800 space-y-4 bg-navy-950">
                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                      <div>
                        <label className="text-[11px] font-medium text-slate-400 block mb-1">
                          HTTP Method
                        </label>
                        <select
                          value={httpMethod}
                          onChange={(e) => setHttpMethod(e.target.value as "GET" | "POST" | "HEAD")}
                          className="w-full h-9 px-3 rounded-lg bg-navy-900 border border-navy-700 text-xs text-white focus:outline-none focus:border-brand-500 font-mono"
                        >
                          <option value="GET">GET</option>
                          <option value="POST">POST</option>
                          <option value="HEAD">HEAD</option>
                        </select>
                      </div>
                      <div className="sm:col-span-2">
                        <label className="text-[11px] font-medium text-slate-400 block mb-1">
                          Custom Headers (JSON Object)
                        </label>
                        <input
                          type="text"
                          value={customHeaders}
                          onChange={(e) => setCustomHeaders(e.target.value)}
                          placeholder='{"Authorization": "Bearer token", "X-Custom": "val"}'
                          className="w-full h-9 px-3 rounded-lg bg-navy-900 border border-navy-700 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-brand-500 font-mono"
                        />
                      </div>
                    </div>

                    {httpMethod === "POST" && (
                      <div>
                        <label className="text-[11px] font-medium text-slate-400 block mb-1">
                          Request Body Payload (JSON / Text)
                        </label>
                        <textarea
                          rows={2}
                          value={customPayload}
                          onChange={(e) => setCustomPayload(e.target.value)}
                          placeholder='{"action": "stress_probe", "timestamp": 123}'
                          className="w-full p-2.5 rounded-lg bg-navy-900 border border-navy-700 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-brand-500 font-mono"
                        />
                      </div>
                    )}
                  </div>
                )}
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
                    aria-label="Toggle WAF Evasion and Payload Encoding Mutations"
                    checked={wafEvasion}
                    onChange={(e) => setWafEvasion(e.target.checked)}
                    className="sr-only peer"
                  />
                  <div className="w-9 h-5 bg-navy-800 peer-focus:outline-none rounded-full peer peer-checked:after:translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:border-slate-300 after:border after:rounded-full after:h-4 after:w-4 after:transition-all peer-checked:bg-brand-600"></div>
                </label>
              </div>

              <div className="flex flex-col sm:flex-row items-center justify-between gap-3 pt-2 border-t border-navy-800">
                <span className="text-xs text-slate-400">
                  Estimated Load: ~<strong className="text-white">{concurrency * 8 * durationSec}</strong> HTTP probes
                  {!canOperate && " • AUDITOR (Read-Only)"}
                </span>
                <Button
                  type="submit"
                  variant="primary"
                  size="md"
                  disabled={!canOperate}
                  isLoading={isRunning}
                  title={!canOperate ? "OPERATOR or ADMIN role required to run BAS simulations" : undefined}
                  className="w-full sm:w-auto gap-2"
                >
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
            {/* Canary A/B Actions & Comparison */}
            <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3 p-3.5 rounded-xl bg-navy-950 border border-navy-800">
              <div className="flex items-center gap-2">
                <GitCompare className="w-4 h-4 text-indigo-400" />
                <span className="text-xs font-semibold text-white">Canary A/B Regression Testing</span>
                {baselineResult ? (
                  <span className="text-[11px] px-2 py-0.5 rounded bg-indigo-500/20 text-indigo-300 border border-indigo-500/40 font-mono">
                    Baseline Active ({baselineResult.id.slice(-6)}) • {baselineResult.rps} RPS
                  </span>
                ) : (
                  <span className="text-[11px] text-slate-400">
                    Set this run as baseline to benchmark against subsequent code changes.
                  </span>
                )}
              </div>
              <div className="flex items-center gap-2">
                {baselineResult ? (
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => setBaselineResult(null)}
                    className="text-xs h-7 border-navy-700 text-slate-400 hover:text-white"
                  >
                    Clear Baseline
                  </Button>
                ) : (
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => setBaselineResult(result)}
                    className="text-xs h-7 border-indigo-500/40 text-indigo-300 hover:text-white gap-1.5"
                  >
                    <GitCompare className="w-3.5 h-3.5" />
                    <span>Set as Baseline (Run A)</span>
                  </Button>
                )}
              </div>
            </div>

            {/* Canary A/B Comparison Card */}
            {result.canaryComparison && (
              <CanaryComparisonCard
                comparison={result.canaryComparison}
                onClearBaseline={() => setBaselineResult(null)}
              />
            )}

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
                      in {Math.round((result.durationMs || 0) / 1000)}s • Profile: {result.trafficPattern || "CONSTANT"}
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
                      {(() => {
                        const defense = getDefenseStatus(result.statusCodes?.wafMitigated403 ?? 0, Boolean(result.rateLimitEnforced));
                        return (
                          <span className={defense.classes}>
                            {defense.isSafe ? <ShieldCheck className="w-4 h-4" /> : <AlertTriangle className="w-4 h-4" />}
                            {defense.text}
                          </span>
                        );
                      })()}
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

            {/* Cyber Threat Emulation & BAS Defense Scorecard */}
            {result.threatScorecard && (
              <CyberThreatScorecardCard
                scorecard={result.threatScorecard}
                audits={result.threatAudits}
              />
            )}

            {/* SRE Capacity & Root-Cause Diagnostics Card */}
            {result.diagnostics && (
              <Card className="border-brand-500/30 bg-navy-900/60">
                <CardHeader className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
                  <div className="space-y-1">
                    <div className="flex items-center gap-2">
                      <Cpu className="w-4 h-4 text-brand-400" />
                      <CardTitle>Autonomous SRE Capacity &amp; Threat Intelligence</CardTitle>
                    </div>
                    <p className="text-xs text-slate-400">
                      Root-cause bottleneck isolation, breaking point discovery, and MTTR resilience evaluation.
                    </p>
                  </div>
                  <div className="flex flex-wrap items-center gap-3">
                    <div className="flex items-center gap-2">
                      <span className="text-xs text-slate-400">Capacity Grade:</span>
                      <span
                        className={`text-sm font-extrabold px-3 py-1 rounded-md border ${getCapacityGradeBadge(
                          result.diagnostics.capacityGrade
                        )}`}
                      >
                        Grade {result.diagnostics.capacityGrade}
                      </span>
                    </div>
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={handleDownloadDossier}
                      className="gap-1.5 text-xs border-brand-500/40 text-brand-300 hover:text-white"
                    >
                      <Download className="w-3.5 h-3.5" />
                      <span>Download Audit Dossier (.md)</span>
                    </Button>
                  </div>
                </CardHeader>
                <CardContent className="p-5 space-y-4">
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-4 p-4 rounded-lg bg-navy-950 border border-navy-800">
                    <div>
                      <span className="text-[11px] text-slate-400">MTTR Resilience Score</span>
                      <div className="text-lg font-bold text-white mt-0.5">
                        {result.diagnostics.mttrResilienceScore} / 100
                      </div>
                      <span className="text-[10px] text-slate-500">Volumetric tolerance rating</span>
                    </div>
                    <div>
                      <span className="text-[11px] text-slate-400">Recommended Max Stable RPS</span>
                      <div className="text-lg font-bold text-emerald-400 mt-0.5">
                        {result.diagnostics.maxStableRps} req/sec
                      </div>
                      <span className="text-[10px] text-slate-500">Safe continuous ceiling</span>
                    </div>
                    <div>
                      <span className="text-[11px] text-slate-400">Knee-of-Curve Breaking Point</span>
                      <div className="text-lg font-bold text-amber-400 mt-0.5">
                        {result.diagnostics.kneeOfCurveRps
                          ? `${result.diagnostics.kneeOfCurveRps} req/sec`
                          : "Not Exceeded (Stable)"}
                      </div>
                      <span className="text-[10px] text-slate-500">Latency spike inflection point</span>
                    </div>
                  </div>

                  <p className="text-xs text-slate-300 leading-relaxed italic border-l-2 border-brand-500 pl-3">
                    &quot;{result.diagnostics.summary}&quot;
                  </p>

                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-2">
                    {/* Detected Bottlenecks */}
                    <div className="space-y-2">
                      <div className="text-xs font-semibold text-slate-300 flex items-center gap-1.5">
                        <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />
                        <span>Identified SRE Bottlenecks ({result.diagnostics.bottlenecksDetected.length})</span>
                      </div>
                      {result.diagnostics.bottlenecksDetected.length === 0 ? (
                        <div className="p-3 rounded-lg bg-navy-950 border border-navy-800 text-[11px] text-emerald-400">
                          ✓ No critical infrastructure bottlenecks observed during this simulation window.
                        </div>
                      ) : (
                        <div className="space-y-1.5">
                          {result.diagnostics.bottlenecksDetected.map((b, i) => (
                            <div
                              key={i}
                              className="p-2.5 rounded-lg bg-amber-500/10 border border-amber-500/20 text-xs text-amber-300 flex items-start gap-2"
                            >
                              <span className="text-amber-400 font-bold">•</span>
                              <span>{b}</span>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>

                    {/* SRE Actionable Recommendations */}
                    <div className="space-y-2">
                      <div className="text-xs font-semibold text-slate-300 flex items-center gap-1.5">
                        <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                        <span>Actionable SRE &amp; DevOps Recommendations</span>
                      </div>
                      <div className="space-y-1.5">
                        {result.diagnostics.recommendations.map((rec, i) => (
                          <div
                            key={i}
                            className="p-2.5 rounded-lg bg-navy-950 border border-navy-800 text-xs text-slate-300 flex items-start gap-2"
                          >
                            <span className="text-brand-400 font-bold">✓</span>
                            <span>{rec}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  </div>
                </CardContent>
              </Card>
            )}

            {/* Google SRE Error Budget Burn & Financial Risk Card */}
            {result.errorBudget && <ErrorBudgetCard errorBudget={result.errorBudget} />}

            {/* Autoscaling Cooldown & MTTR Stress Resilience Card */}
            {result.cooldownMetrics && <AutoscalingCooldownCard metrics={result.cooldownMetrics} />}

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
                    <WidgetErrorBoundary title="Stress Trajectory Chart">
                      <ResponsiveContainer width="100%" height="100%">
                        <AreaChart data={result.timeline} margin={{ top: 10, right: 10, left: 0, bottom: 0 }}>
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
                    </WidgetErrorBoundary>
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
                <CardHeader className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3">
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
                    <Badge variant={getResilienceBadgeVariant(result.wafResilienceScore || 0)}>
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
                            <span className={getProbeStatusClass(probe.statusCode)}>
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

            {/* Live Telemetry Event Stream */}
            {result.telemetryLogs && result.telemetryLogs.length > 0 && (
              <TelemetryLogsViewer logs={result.telemetryLogs} />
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
