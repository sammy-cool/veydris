"use client";

import React, { useEffect, useState, useRef } from "react";
import {
  Globe,
  Plus,
  ShieldCheck,
  ShieldAlert,
  Radio,
  ExternalLink,
  Lock,
  RefreshCw,
  Trash2,
  LayoutGrid,
  List,
  Radar,
  Server,
  Check,
  Shield,
} from "lucide-react";
import Link from "next/link";
import { TopHeader } from "@/components/layout/TopHeader";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardHeader, CardContent } from "@/components/ui/Card";
import { Modal } from "@/components/ui/Modal";
import { InfoTooltip } from "@/components/ui/InfoTooltip";
import { WidgetErrorBoundary } from "@/components/ui/WidgetErrorBoundary";
import { TargetDto, VulnerabilityDto } from "@/types";
import { formatDate } from "@/lib/utils";
import { getScoreGrade } from "@/lib/domain/calculator";
import { AttackPathGraph } from "@/components/attack-surface/AttackPathGraph";
import { BRAND } from "@/config/brand";
import { useCurrentUser } from "@/hooks/useCurrentUser";
import { isAdminRole, isOperatorOrAdmin } from "@/config/rbac";

function getTargetCardScoreStyle(score: number): string {
  if (score < 70) return "border-red-500/30 bg-red-950/10";
  if (score < 85) return "border-amber-500/30 bg-amber-950/10";
  return "border-navy-800 bg-navy-900/60";
}

function getGradeBadgeStyle(grade: string): string {
  if (grade === "A") return "bg-emerald-500/20 text-emerald-300 border-emerald-500/40";
  if (grade === "B") return "bg-blue-500/20 text-blue-300 border-blue-500/40";
  if (grade === "C") return "bg-amber-500/20 text-amber-300 border-amber-500/40";
  return "bg-red-500/20 text-red-300 border-red-500/40";
}

function getScoreBarColor(score: number): string {
  if (score >= 85) return "bg-emerald-500";
  if (score >= 70) return "bg-amber-500";
  return "bg-red-500";
}

function getSslStatusTextColor(sslStatus: string): string {
  if (sslStatus === "Valid") return "text-emerald-400";
  if (sslStatus === "Expiring") return "text-amber-400";
  return "text-red-400";
}

function getScoreTextColor(score: number): string {
  if (score >= 90) return "text-emerald-400";
  if (score >= 70) return "text-amber-400";
  return "text-red-400";
}

function getSslBadgeVariant(sslStatus: string): "success" | "warning" | "neutral" | "danger" {
  if (sslStatus === "Valid") return "success";
  if (sslStatus === "Expiring") return "warning";
  if (sslStatus === "None") return "neutral";
  return "danger";
}

interface DiscoveredSubdomain {
  subdomain: string;
  fqdn: string;
  ipAddresses: string[];
  cnames: string[];
  isAlive: boolean;
  httpStatus?: number;
  server?: string;
  responseTimeMs?: number;
}

function renderTableContent(
  isLoading: boolean,
  targets: TargetDto[],
  canOperate: boolean,
  canAdmin: boolean,
  scanningTargetId: string | null,
  recheckingTargetId: string | null,
  handleRecheckHealth: (id: string) => void,
  handleOpenSubdomainDiscovery: (target: TargetDto) => void,
  handleQuickScan: (id: string) => void,
  handleDownloadWafBundle: (target: TargetDto) => void,
  setTargetToDelete: (target: { id: string; name: string }) => void
) {
  if (isLoading) {
    return (
      <tr>
        <td colSpan={8} className="py-8 text-center text-slate-500">
          Loading targets...
        </td>
      </tr>
    );
  }
  if (targets.length === 0) {
    return (
      <tr>
        <td colSpan={8} className="py-12 px-6 text-center">
          <div className="flex flex-col items-center justify-center space-y-3 max-w-md mx-auto">
            <div className="w-12 h-12 rounded-xl bg-navy-800 border border-navy-700 flex items-center justify-center text-brand-400 shadow-inner">
              <Globe className="w-6 h-6" />
            </div>
            <div className="text-sm font-bold text-white">No Monitored Targets Configured</div>
            <p className="text-xs text-slate-400 leading-relaxed">
              Your workspace is clean and isolated. Click &quot;Add Target Domain&quot; to register your web app or API endpoint and start automated scanning.
            </p>
          </div>
        </td>
      </tr>
    );
  }
  return targets.map((target) => (
    <tr key={target.id} className="hover:bg-navy-850/50 transition-colors">
      <td className="py-3.5 px-5">
        <div className="font-semibold text-white flex items-center gap-2">
          <Globe className="w-3.5 h-3.5 text-brand-400" />
          <span>{target.name}</span>
        </div>
        <a
          href={target.url}
          target="_blank"
          rel="noreferrer"
          className="text-[11px] text-slate-400 hover:text-brand-300 font-mono flex items-center gap-1 mt-0.5"
        >
          <span>{target.url}</span>
          <ExternalLink className="w-2.5 h-2.5" />
        </a>
      </td>
      <td className="py-3.5 px-5">
        <span className="capitalize px-2 py-0.5 rounded text-[10px] font-medium bg-navy-800 text-slate-300 border border-navy-700">
          {target.environment}
        </span>
      </td>
      <td className="py-3.5 px-5 font-bold">
        <span className={getScoreTextColor(target.securityScore)}>
          {target.securityScore} / 100
        </span>
      </td>
      <td className="py-3.5 px-5">
        {target.codeAnalyses && target.codeAnalyses.length > 0 ? (
          <Link
            href={`/dashboard/code-analysis`}
            className="flex items-center gap-1.5 hover:opacity-80 transition"
          >
            <span
              className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                target.codeAnalyses[0].qualityGate === "PASSED"
                  ? "bg-emerald-500/10 text-emerald-400 border border-emerald-500/20"
                  : "bg-rose-500/10 text-rose-400 border border-rose-500/20"
              }`}
            >
              {target.codeAnalyses[0].qualityGate}
            </span>
            <span className="text-[10px] text-slate-400 font-mono hidden xl:inline">
              ({target.codeAnalyses[0].securityRating}/{target.codeAnalyses[0].reliabilityRating}/{target.codeAnalyses[0].maintainabilityRating})
            </span>
          </Link>
        ) : (
          <Link
            href={`/dashboard/code-analysis`}
            className="text-[10px] text-slate-500 hover:text-brand-400 italic"
          >
            + Run SAST
          </Link>
        )}
      </td>
      <td className="py-3.5 px-5">
        <div className="flex items-center gap-1.5">
          <Badge variant={getSslBadgeVariant(target.sslStatus)}>
            {target.sslStatus}
          </Badge>
          {canOperate && (
            <button
              type="button"
              onClick={() => handleRecheckHealth(target.id)}
              disabled={recheckingTargetId === target.id}
              title="Re-probe SSL & live endpoint health"
              aria-label={`Re-probe SSL health for ${target.name}`}
              className="text-slate-500 hover:text-brand-300 min-h-[44px] min-w-[44px] sm:min-h-0 sm:min-w-0 sm:p-1 flex items-center justify-center rounded hover:bg-navy-800 transition-colors"
            >
              <RefreshCw
                className={`w-3 h-3 ${
                  recheckingTargetId === target.id ? "animate-spin text-brand-400" : ""
                }`}
              />
            </button>
          )}
        </div>
      </td>
      <td className="py-3.5 px-5 font-semibold text-white">
        {target._count?.vulnerabilities || 0} issues
      </td>
      <td className="py-3.5 px-5 text-slate-400">
        {formatDate(target.lastScannedAt)}
      </td>
      <td className="py-3.5 px-5 text-right">
        <div className="flex items-center justify-end gap-1.5">
          {canOperate && (
            <Button
              size="sm"
              variant="ghost"
              onClick={() => handleOpenSubdomainDiscovery(target)}
              className="h-7 text-[11px] px-2 gap-1 text-slate-400 hover:text-white"
              title="Discover Subdomains & Shadow IT"
            >
              <Radar className="w-3 h-3 text-brand-400" />
              <span>Subdomains</span>
            </Button>
          )}
          {canOperate && (
            <Button
              size="sm"
              variant="ghost"
              onClick={() => handleDownloadWafBundle(target)}
              className="h-7 text-[11px] px-2 gap-1 text-emerald-400 hover:text-emerald-300"
              title="Download Target-Wide Nginx Virtual Patch Ruleset"
            >
              <Shield className="w-3 h-3" />
              <span>WAF</span>
            </Button>
          )}
          {canOperate && (
            <Button
              size="sm"
              variant="outline"
              disabled={scanningTargetId === target.id}
              onClick={() => handleQuickScan(target.id)}
              className="h-7 text-[11px] px-2.5 gap-1"
            >
              {scanningTargetId === target.id ? (
                <>
                  <RefreshCw className="w-3 h-3 text-brand-400 animate-spin" />
                  <span>Auditing...</span>
                </>
              ) : (
                <>
                  <Radio className="w-3 h-3 text-brand-400" />
                  <span>Audit Now</span>
                </>
              )}
            </Button>
          )}
          {canAdmin && (
            <button
              type="button"
              onClick={() => setTargetToDelete({ id: target.id, name: target.name })}
              aria-label={`Delete target ${target.name}`}
              className="text-slate-400 hover:text-red-400 min-h-[44px] min-w-[44px] sm:min-h-0 sm:min-w-0 sm:p-1.5 flex items-center justify-center rounded hover:bg-navy-800 transition-colors"
              title="Delete Target"
            >
              <Trash2 className="w-3.5 h-3.5" />
            </button>
          )}
        </div>
      </td>
    </tr>
  ));
}

function renderSubdomainContent(
  isDiscoveringSubdomains: boolean,
  subdomainError: string | null,
  discoveredSubdomains: DiscoveredSubdomain[],
  targets: TargetDto[],
  addingSubdomain: string | null,
  handleAddDiscoveredAsTarget: (fqdn: string) => void
) {
  if (isDiscoveringSubdomains) {
    return (
      <div className="py-12 flex flex-col items-center justify-center space-y-3">
        <Radar className="w-10 h-10 text-brand-400 animate-pulse" />
        <div className="text-center">
          <p className="text-sm font-semibold text-white">Enumerating High-Value Subdomains</p>
          <p className="text-xs text-slate-400 mt-1">Probing A, CNAME records &amp; HTTP availability across 20+ hostnames...</p>
        </div>
      </div>
    );
  }
  if (subdomainError) {
    return (
      <div role="alert" className="p-4 rounded-lg bg-rose-950/40 border border-rose-500/30 text-xs text-rose-300 flex items-center gap-2">
        <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0" />
        <span>{subdomainError}</span>
      </div>
    );
  }
  if (discoveredSubdomains.length === 0) {
    return (
      <div className="py-8 text-center text-xs text-slate-400 space-y-2">
        <Server className="w-8 h-8 text-slate-500 mx-auto" />
        <p>No active subdomains discovered from the baseline wordlist.</p>
      </div>
    );
  }
  return (
    <div className="space-y-2 max-h-80 overflow-y-auto pr-1">
      <div className="text-xs font-semibold text-slate-300 flex items-center justify-between">
        <span>Discovered Hostnames ({discoveredSubdomains.length})</span>
        <span className="text-[11px] text-slate-500 font-mono">1-Click Attack Surface Ingestion</span>
      </div>
      <div className="space-y-2">
        {discoveredSubdomains.map((item) => {
          const alreadyAdded = targets.some((t) => t.url.includes(item.fqdn));
          return (
            <div
              key={item.fqdn}
              className="p-3 rounded-lg bg-navy-950 border border-navy-800 flex flex-wrap items-center justify-between gap-3 text-xs"
            >
              <div className="space-y-1 min-w-0">
                <div className="flex items-center gap-2">
                  <span className="font-mono font-semibold text-white truncate">{item.fqdn}</span>
                  {item.httpStatus && (
                    <span
                      className={`px-1.5 py-0.2 rounded text-[10px] font-mono ${
                        item.httpStatus < 400
                          ? "bg-emerald-500/10 text-emerald-400 border border-emerald-500/20"
                          : "bg-amber-500/10 text-amber-400 border border-amber-500/20"
                      }`}
                    >
                      HTTP {item.httpStatus}
                    </span>
                  )}
                  {item.responseTimeMs && (
                    <span className="text-[10px] font-mono text-slate-500">
                      {item.responseTimeMs}ms
                    </span>
                  )}
                </div>
                <div className="flex items-center gap-2 text-[11px] text-slate-400 font-mono truncate">
                  {item.ipAddresses.length > 0 && (
                    <span>IP: {item.ipAddresses.join(", ")}</span>
                  )}
                  {item.cnames.length > 0 && (
                    <span className="text-brand-300">CNAME: {item.cnames[0]}</span>
                  )}
                </div>
              </div>

              <div>
                {alreadyAdded ? (
                  <span className="px-2 py-1 rounded bg-navy-800 text-slate-400 text-[11px] font-medium border border-navy-700 flex items-center gap-1">
                    <Check className="w-3 h-3 text-emerald-400" />
                    <span>Monitored</span>
                  </span>
                ) : (
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={addingSubdomain === item.fqdn}
                    onClick={() => handleAddDiscoveredAsTarget(item.fqdn)}
                    className="h-7 text-[11px] px-2.5 gap-1"
                  >
                    <Plus className="w-3 h-3 text-brand-400" />
                    <span>{addingSubdomain === item.fqdn ? "Adding..." : "Add Target"}</span>
                  </Button>
                )}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}

export default function TargetsPage() {
  const sessionUser = useCurrentUser();
  const canOperate = isOperatorOrAdmin(sessionUser.role);
  const canAdmin = isAdminRole(sessionUser.role);
  const [targets, setTargets] = useState<TargetDto[]>([]);
  const [vulnerabilities, setVulnerabilities] = useState<VulnerabilityDto[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [scanningTargetId, setScanningTargetId] = useState<string | null>(null);
  const [recheckingTargetId, setRecheckingTargetId] = useState<string | null>(null);
  const [viewMode, setViewMode] = useState<"table" | "matrix" | "topology">("table");

  // Add Target Modal State
  const [isModalOpen, setIsModalOpen] = useState(false);
  const [targetName, setTargetName] = useState("");
  const [targetUrl, setTargetUrl] = useState("");
  const [environment, setEnvironment] = useState<"production" | "staging" | "development">("production");
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [addError, setAddError] = useState<string | null>(null);

  // Delete Target Modal State
  const [targetToDelete, setTargetToDelete] = useState<{ id: string; name: string } | null>(null);
  const [isDeleting, setIsDeleting] = useState(false);

  // Subdomain Discovery Modal State
  const [subdomainModalTarget, setSubdomainModalTarget] = useState<TargetDto | null>(null);
  const [isDiscoveringSubdomains, setIsDiscoveringSubdomains] = useState(false);
  const [discoveredSubdomains, setDiscoveredSubdomains] = useState<
    Array<{
      subdomain: string;
      fqdn: string;
      ipAddresses: string[];
      cnames: string[];
      isAlive: boolean;
      httpStatus?: number;
      server?: string;
      responseTimeMs?: number;
    }>
  >([]);
  const [addingSubdomain, setAddingSubdomain] = useState<string | null>(null);
  const [targetError, setTargetError] = useState<string | null>(null);
  const [subdomainError, setSubdomainError] = useState<string | null>(null);
  const [deleteError, setDeleteError] = useState<string | null>(null);
  const targetsAbortRef = useRef<AbortController | null>(null);
  const subdomainAbortRef = useRef<AbortController | null>(null);

  const handleOpenSubdomainDiscovery = async (target: TargetDto) => {
    if (subdomainAbortRef.current) subdomainAbortRef.current.abort();
    const controller = new AbortController();
    subdomainAbortRef.current = controller;
    setSubdomainModalTarget(target);
    setIsDiscoveringSubdomains(true);
    setDiscoveredSubdomains([]);
    setSubdomainError(null);
    try {
      const res = await fetch("/api/targets/subdomains", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ targetId: target.id }),
        signal: controller.signal,
      });
      const data = await res.json().catch(() => null);
      if (!res.ok) {
        throw new Error(data?.error || `Subdomain discovery failed with HTTP ${res.status}`);
      }
      setDiscoveredSubdomains(data?.subdomains || []);
    } catch (err) {
      if (err instanceof Error && err.name === "AbortError") return;
      setSubdomainError(err instanceof Error ? err.message : "Subdomain discovery failed.");
    } finally {
      if (!controller.signal.aborted) {
        setIsDiscoveringSubdomains(false);
      }
    }
  };

  const handleAddDiscoveredAsTarget = async (fqdn: string) => {
    setAddingSubdomain(fqdn);
    setSubdomainError(null);
    try {
      const res = await fetch("/api/targets", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: fqdn,
          url: `https://${fqdn}`,
          environment: subdomainModalTarget?.environment || "production",
        }),
      });
      const data = await res.json().catch(() => null);
      if (res.ok) {
        await fetchTargets();
      } else {
        setSubdomainError(data?.error || `Failed to add ${fqdn} (HTTP ${res.status}).`);
      }
    } catch (err) {
      setSubdomainError(err instanceof Error ? err.message : "Network error adding subdomain target.");
    } finally {
      setAddingSubdomain(null);
    }
  };

  const fetchTargets = async () => {
    if (targetsAbortRef.current) targetsAbortRef.current.abort();
    const controller = new AbortController();
    targetsAbortRef.current = controller;
    setTargetError(null);
    try {
      setIsLoading(true);
      const [targetsRes, vulnsRes] = await Promise.all([
        fetch("/api/targets", { signal: controller.signal }),
        fetch("/api/vulnerabilities?limit=200", { signal: controller.signal }),
      ]);
      if (targetsRes.status === 401 || vulnsRes.status === 401) {
        window.location.assign("/login");
        return;
      }
      const data = await targetsRes.json().catch(() => null);
      const vulnData = await vulnsRes.json().catch(() => null);
      if (targetsRes.ok) {
        setTargets(Array.isArray(data) ? data : []);
      } else {
        setTargets([]);
        setTargetError(data?.error || `Failed to load monitored targets (HTTP ${targetsRes.status}).`);
      }
      if (vulnsRes.ok) {
        setVulnerabilities(Array.isArray(vulnData) ? vulnData : []);
      } else {
        setVulnerabilities([]);
      }
    } catch (err) {
      if (err instanceof Error && err.name === "AbortError") return;
      setTargetError("Network error while loading monitored targets.");
      setTargets([]);
      setVulnerabilities([]);
    } finally {
      if (!controller.signal.aborted) {
        setIsLoading(false);
      }
    }
  };

  useEffect(() => {
    fetchTargets();
    return () => {
      if (targetsAbortRef.current) targetsAbortRef.current.abort();
      if (subdomainAbortRef.current) subdomainAbortRef.current.abort();
    };
  }, []);

  const handleAddTarget = async (e: React.FormEvent) => {
    e.preventDefault();
    setIsSubmitting(true);
    setAddError(null);
    try {
      const res = await fetch("/api/targets", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: targetName,
          url: targetUrl,
          environment,
        }),
      });
      if (res.ok) {
        setIsModalOpen(false);
        setTargetName("");
        setTargetUrl("");
        await fetchTargets();
      } else {
        const data = await res.json().catch(() => ({}));
        setAddError(data.error || "Failed to register target.");
      }
    } catch (err: unknown) {
      setAddError(err instanceof Error ? err.message : "Network error registering target.");
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleQuickScan = async (targetId: string) => {
    setTargetError(null);
    try {
      setScanningTargetId(targetId);
      const res = await fetch("/api/scans?wait=true", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ targetId, profile: "OWASP_TOP_10", mockMode: false }),
      });
      const data = await res.json().catch(() => null);
      if (!res.ok) {
        throw new Error(data?.error || `Quick scan failed with HTTP ${res.status}`);
      }
      await fetchTargets();
    } catch (err) {
      setTargetError(err instanceof Error ? err.message : "Failed to run quick scan.");
    } finally {
      setScanningTargetId(null);
    }
  };

  const handleRecheckHealth = async (id: string) => {
    setTargetError(null);
    try {
      setRecheckingTargetId(id);
      const res = await fetch("/api/targets", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ id }),
      });
      const data = await res.json().catch(() => null);
      if (res.ok) {
        await fetchTargets();
      } else {
        setTargetError(data?.error || `Failed to re-probe SSL health (HTTP ${res.status}).`);
      }
    } catch (err) {
      setTargetError(err instanceof Error ? err.message : "Network error re-probing target.");
    } finally {
      setRecheckingTargetId(null);
    }
  };

  const handleDownloadWafBundle = async (target: TargetDto) => {
    setTargetError(null);
    try {
      const res = await fetch("/api/remediation/waf", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ targetId: target.id, format: "nginx", download: true }),
      });
      if (!res.ok) {
        const errData = await res.json().catch(() => null);
        setTargetError(errData?.error || `Failed to generate WAF bundle (HTTP ${res.status}).`);
        return;
      }
      const text = await res.text();
      const blob = new Blob([text], { type: "text/plain;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `veydris-${target.name.toLowerCase().replace(/[^a-z0-9]+/g, "-")}-waf.conf`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
    } catch (err) {
      setTargetError(err instanceof Error ? err.message : "Failed to download WAF bundle.");
    }
  };

  const handleConfirmDelete = async () => {
    if (!targetToDelete) return;
    setDeleteError(null);
    try {
      setIsDeleting(true);
      const res = await fetch(`/api/targets?id=${encodeURIComponent(targetToDelete.id)}`, { method: "DELETE" });
      const data = await res.json().catch(() => null);
      if (res.ok) {
        setTargetToDelete(null);
        await fetchTargets();
      } else {
        setDeleteError(data?.error || `Failed to delete target (HTTP ${res.status}).`);
      }
    } catch (err) {
      setDeleteError(err instanceof Error ? err.message : "Network error deleting target.");
    } finally {
      setIsDeleting(false);
    }
  };

  const avgScore =
    targets.length > 0
      ? Math.round(targets.reduce((acc, t) => acc + t.securityScore, 0) / targets.length)
      : null;

  return (
    <div className="flex flex-col min-h-screen">
      <TopHeader
        title="Monitored Targets & Attack Surfaces"
        description="Continuous asset discovery and perimeter health monitoring"
        glossaryKey="asm"
        onNewScanClick={canOperate ? () => setIsModalOpen(true) : undefined}
      />

      <div className="p-4 sm:p-6 space-y-6 flex-1">
        <div className="p-3 rounded-xl bg-navy-900/90 border border-brand-500/20 text-xs text-slate-300 flex items-center justify-between gap-2">
          <span>
            <strong className="text-white">Authorized Assets Scope:</strong> Register only domains, staging apps, and APIs you own or hold written authorization to monitor.
          </span>
        </div>
        {targetError && (
          <div role="alert" className="p-3.5 rounded-xl bg-rose-950/40 border border-rose-500/30 text-xs text-rose-300 flex items-center justify-between gap-3">
            <span>{targetError}</span>
            <Button size="sm" variant="outline" onClick={fetchTargets} className="shrink-0">
              Retry
            </Button>
          </div>
        )}
        {/* Metric Cards Row */}
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
          <Card>
            <CardContent className="p-5 flex items-center justify-between">
              <div>
                <span className="text-xs text-slate-400">Total Monitored Targets</span>
                <div className="text-2xl font-bold text-white mt-1">{targets.length}</div>
              </div>
              <div className="w-10 h-10 rounded-lg bg-navy-800 flex items-center justify-center text-brand-400">
                <Globe className="w-5 h-5" />
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardContent className="p-5 flex items-center justify-between">
              <div>
                <span className="text-xs text-slate-400">Average Security Posture</span>
                <div className={`text-2xl font-bold mt-1 ${avgScore !== null ? "text-emerald-400" : "text-slate-300"}`}>
                  {avgScore !== null ? `${avgScore}/100` : "—/100"}
                </div>
              </div>
              <div className="w-10 h-10 rounded-lg bg-emerald-500/10 flex items-center justify-center text-emerald-400">
                <ShieldCheck className="w-5 h-5" />
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardContent className="p-5 flex items-center justify-between">
              <div>
                <div className="flex items-center gap-1.5">
                  <span className="text-xs text-slate-400">Perimeter TLS Cipher Health</span>
                  <InfoTooltip glossaryKey="dast" />
                </div>
                <div className="text-2xl font-bold text-blue-400 mt-1">
                  {targets.length === 0
                    ? "—"
                    : `${Math.round((targets.filter((t) => t.sslStatus === "Valid").length / targets.length) * 100)}% Valid`}
                </div>
              </div>
              <div className="w-10 h-10 rounded-lg bg-blue-500/10 flex items-center justify-center text-blue-400">
                <Lock className="w-5 h-5" />
              </div>
            </CardContent>
          </Card>
        </div>

        {/* Action Bar */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h3 className="text-base font-semibold text-white">Target Inventory &amp; Attack Surface</h3>
            <p className="text-xs text-slate-400">Configured hostnames and continuous API endpoints</p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <div role="tablist" aria-label="Target view modes" className="flex rounded-lg bg-navy-950 p-1 border border-navy-800 overflow-x-auto max-w-full">
              <button
                role="tab"
                aria-selected={viewMode === "table"}
                type="button"
                onClick={() => setViewMode("table")}
                className={`px-3 py-1.5 min-h-[44px] text-xs font-medium rounded flex items-center gap-1.5 transition-colors ${
                  viewMode === "table" ? "bg-navy-850 text-white font-semibold shadow-sm" : "text-slate-400 hover:text-white"
                }`}
              >
                <List className="w-3.5 h-3.5" />
                <span>Table</span>
              </button>
              <button
                role="tab"
                aria-selected={viewMode === "matrix"}
                type="button"
                onClick={() => setViewMode("matrix")}
                className={`px-3 py-1.5 min-h-[44px] text-xs font-medium rounded flex items-center gap-1.5 transition-colors ${
                  viewMode === "matrix" ? "bg-navy-850 text-white font-semibold shadow-sm" : "text-slate-400 hover:text-white"
                }`}
              >
                <LayoutGrid className="w-3.5 h-3.5" />
                <span>Surface Heatmap</span>
              </button>
              <button
                role="tab"
                aria-selected={viewMode === "topology"}
                type="button"
                onClick={() => setViewMode("topology")}
                className={`px-3 py-1.5 min-h-[44px] text-xs font-medium rounded flex items-center gap-1.5 transition-colors ${
                  viewMode === "topology" ? "bg-brand-600 text-white font-semibold shadow-sm" : "text-slate-400 hover:text-white"
                }`}
              >
                <Radar className="w-3.5 h-3.5" />
                <span>Attack Path Topology</span>
              </button>
            </div>
            {canOperate && (
              <Button size="sm" variant="primary" onClick={() => setIsModalOpen(true)} className="gap-1.5">
                <Plus className="w-4 h-4" />
                <span>Add Target Domain</span>
              </Button>
            )}
          </div>
        </div>

        {/* Interactive Attack Path & Blast Radius Topology */}
        {viewMode === "topology" && (
          <WidgetErrorBoundary title="Attack Path Topology">
            <AttackPathGraph targets={targets} vulnerabilities={vulnerabilities} />
          </WidgetErrorBoundary>
        )}

        {/* Attack Surface Heatmap Matrix */}
        {viewMode === "matrix" && (
          targets.length === 0 ? (
            <Card>
              <CardContent className="p-10 text-center text-xs text-slate-400">
                No monitored targets in this workspace yet. Add a target above to visualize your attack surface matrix.
              </CardContent>
            </Card>
          ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {targets.map((target) => {
              const grade = getScoreGrade(target.securityScore);
              const isHttps = target.url.startsWith("https://");
              return (
                <Card
                  key={target.id}
                  className={`border transition-all hover:border-brand-500/40 ${getTargetCardScoreStyle(
                    target.securityScore
                  )}`}
                >
                  <CardHeader className="pb-3 border-b border-navy-800/60 flex items-start justify-between">
                    <div className="space-y-1 min-w-0 pr-2">
                      <div className="flex items-center gap-2">
                        <span className="font-semibold text-white text-sm truncate">{target.name}</span>
                        <span
                          className={`text-[9px] uppercase px-1.5 py-0.5 rounded font-semibold border ${
                            target.environment === "production"
                              ? "bg-red-500/10 text-red-400 border-red-500/20"
                              : "bg-blue-500/10 text-blue-400 border-blue-500/20"
                          }`}
                        >
                          {target.environment}
                        </span>
                      </div>
                      <a
                        href={target.url}
                        target="_blank"
                        rel="noreferrer"
                        className="text-xs text-brand-400 hover:text-brand-300 font-mono truncate flex items-center gap-1"
                      >
                        <span className="truncate">{target.url}</span>
                        <ExternalLink className="w-3 h-3 shrink-0" />
                      </a>
                    </div>
                    <div
                      className={`w-9 h-9 rounded-lg flex items-center justify-center font-black text-sm border shrink-0 ${getGradeBadgeStyle(
                        grade
                      )}`}
                    >
                      {grade}
                    </div>
                  </CardHeader>
                  <CardContent className="p-4 space-y-3.5">
                    {/* Score Bar */}
                    <div className="space-y-1">
                      <div className="flex justify-between text-xs">
                        <span className="text-slate-400">Security Score</span>
                        <span className="font-bold text-white">{target.securityScore}/100</span>
                      </div>
                      <div className="w-full bg-navy-950 h-2 rounded-full overflow-hidden border border-navy-800">
                        <div
                          className={`h-full transition-all ${getScoreBarColor(target.securityScore)}`}
                          style={{ width: `${target.securityScore}%` }}
                        />
                      </div>
                    </div>

                    {/* Threat Vectors & Status */}
                    <div className="grid grid-cols-2 gap-2 text-[11px]">
                      <div className="p-2 rounded bg-navy-950/80 border border-navy-800 space-y-0.5">
                        <span className="text-slate-400">Transport Layer</span>
                        <div className="flex items-center gap-1 font-semibold text-white">
                          <Lock className={`w-3 h-3 ${isHttps ? "text-emerald-400" : "text-red-400"}`} />
                          <span>{isHttps ? "HTTPS TLS" : "Plaintext HTTP"}</span>
                        </div>
                      </div>
                      <div className="p-2 rounded bg-navy-950/80 border border-navy-800 space-y-0.5">
                        <span className="text-slate-400">SSL Certificate</span>
                        <div className="font-semibold">
                          <span className={getSslStatusTextColor(target.sslStatus)}>
                            {target.sslStatus}
                          </span>
                        </div>
                      </div>
                    </div>

                    {/* Active Issues Breakdown */}
                    <div className="flex flex-wrap items-center justify-between gap-2 pt-1 border-t border-navy-800/80 text-xs">
                      <Link
                        href={`/dashboard/vulnerabilities?targetId=${encodeURIComponent(target.id)}`}
                        className="text-slate-400 hover:text-white flex items-center gap-1 text-[11px]"
                      >
                        <ShieldAlert className="w-3.5 h-3.5 text-amber-400" />
                        <span className="font-semibold text-white">{target._count?.vulnerabilities || 0}</span> findings
                      </Link>
                      <div className="flex items-center gap-1.5">
                        {canOperate && (
                          <>
                            <button
                              type="button"
                              onClick={() => handleRecheckHealth(target.id)}
                              disabled={recheckingTargetId === target.id}
                              aria-label={`Re-probe TLS health for ${target.name}`}
                              className="min-h-[44px] min-w-[44px] sm:min-h-0 sm:min-w-0 sm:p-1.5 flex items-center justify-center text-slate-400 hover:text-white rounded hover:bg-navy-800"
                              title="Re-probe TLS Health"
                            >
                              <RefreshCw className={`w-3.5 h-3.5 ${recheckingTargetId === target.id ? "animate-spin text-brand-400" : ""}`} />
                            </button>
                            <Button
                              size="sm"
                              variant="ghost"
                              onClick={() => handleOpenSubdomainDiscovery(target)}
                              className="h-7 text-[11px] px-2 gap-1 text-slate-400 hover:text-white"
                              title="Discover Subdomains & Shadow IT"
                            >
                              <Radar className="w-3 h-3 text-brand-400" />
                              <span>Subdomains</span>
                            </Button>
                            <Button
                              size="sm"
                              variant="secondary"
                              disabled={scanningTargetId === target.id}
                              onClick={() => handleQuickScan(target.id)}
                              className="h-7 text-[11px] px-2 gap-1"
                            >
                              <Radio className="w-3 h-3 text-brand-400" />
                              <span>Audit</span>
                            </Button>
                          </>
                        )}
                      </div>
                    </div>
                  </CardContent>
                </Card>
              );
            })}
          </div>
          )
        )}

        {/* Targets Table */}
        {viewMode === "table" && (
          <Card>
          <CardContent className="p-0 overflow-x-auto">
            <table className="w-full text-left text-xs text-slate-300">
              <thead className="bg-navy-950 text-slate-400 border-b border-navy-800 uppercase tracking-wider text-[10px]">
                <tr>
                  <th className="py-3 px-5">Target Name &amp; URL</th>
                  <th className="py-3 px-5">Environment</th>
                  <th className="py-3 px-5">Security Posture</th>
                  <th className="py-3 px-5">Quality Gate</th>
                  <th className="py-3 px-5">SSL / TLS</th>
                  <th className="py-3 px-5">Active Findings</th>
                  <th className="py-3 px-5">Last Audited</th>
                  <th className="py-3 px-5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-navy-800">
                {renderTableContent(
                  isLoading,
                  targets,
                  canOperate,
                  canAdmin,
                  scanningTargetId,
                  recheckingTargetId,
                  handleRecheckHealth,
                  handleOpenSubdomainDiscovery,
                  handleQuickScan,
                  handleDownloadWafBundle,
                  setTargetToDelete
                )}
              </tbody>
            </table>
          </CardContent>
        </Card>
        )}
      </div>

      {/* Add Target Modal */}
      <Modal
        isOpen={isModalOpen}
        onClose={() => {
          setIsModalOpen(false);
          setAddError(null);
        }}
        title="Add Monitored Target"
        description="Register a web domain, subdomain, or API endpoint for automated DAST testing."
      >
        <form onSubmit={handleAddTarget} className="space-y-4">
          <div className="space-y-1.5">
            <label htmlFor="add-target-name" className="text-xs font-medium text-slate-300">Target Name / Identifier</label>
            <input
              id="add-target-name"
              type="text"
              required
              value={targetName}
              onChange={(e) => setTargetName(e.target.value)}
              placeholder="e.g. Production Billing API"
              className="w-full h-10 px-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-brand-500"
            />
          </div>

          <div className="space-y-1.5">
            <label htmlFor="add-target-url" className="text-xs font-medium text-slate-300">Target URL</label>
            <input
              id="add-target-url"
              type="text"
              required
              value={targetUrl}
              onChange={(e) => setTargetUrl(e.target.value)}
              placeholder={BRAND.productionUrl}
              className="w-full h-10 px-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-brand-500"
            />
          </div>

          <div className="p-2.5 rounded-lg bg-navy-950/80 border border-navy-800 text-[11px] text-slate-400 flex items-center gap-2">
            <Lock className="w-3.5 h-3.5 text-brand-400 flex-shrink-0" />
            <span>SSL certificate validity, expiration, and reachability are automatically probed live over the network upon registration.</span>
          </div>

          <div className="space-y-1.5">
            <label htmlFor="add-target-env" className="text-xs font-medium text-slate-300">Environment</label>
            <select
              id="add-target-env"
              value={environment}
              onChange={(e) => setEnvironment(e.target.value as "production" | "staging" | "development")}
              className="w-full h-10 px-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white focus:outline-none focus:border-brand-500"
            >
              <option value="production">Production</option>
              <option value="staging">Staging</option>
              <option value="development">Development</option>
            </select>
          </div>

          {addError && (
            <div role="alert" className="p-3 rounded-lg bg-red-950/40 border border-red-500/30 text-xs text-red-300 flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-red-400 shrink-0" />
              <span>{addError}</span>
            </div>
          )}

          <div className="pt-2 flex items-center justify-end gap-2">
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={() => {
                setIsModalOpen(false);
                setAddError(null);
              }}
            >
              Cancel
            </Button>
            <Button type="submit" variant="primary" size="sm" isLoading={isSubmitting}>
              Register Target
            </Button>
          </div>
        </form>
      </Modal>

      {/* Delete Confirmation Modal */}
      <Modal
        isOpen={Boolean(targetToDelete)}
        onClose={() => {
          setTargetToDelete(null);
          setDeleteError(null);
        }}
        title="Delete Monitored Target"
        description="Permanently remove target and purge all associated scan logs and findings."
      >
        <div className="space-y-4">
          {deleteError && (
            <div role="alert" className="p-3 rounded-lg bg-rose-950/40 border border-rose-500/30 text-xs text-rose-300">
              {deleteError}
            </div>
          )}
          <div className="p-3 rounded-lg bg-red-950/30 border border-red-500/30 text-xs text-red-200 space-y-1">
            <p className="font-semibold flex items-center gap-1.5 text-red-300">
              <ShieldAlert className="w-4 h-4 text-red-400 shrink-0" />
              Destructive Action Warning
            </p>
            <p>
              Are you sure you want to delete <span className="font-bold text-white">&quot;{targetToDelete?.name}&quot;</span>? All associated vulnerability reports, audit history, and telemetry data will be immediately removed.
            </p>
          </div>

          <div className="flex items-center justify-end gap-2 pt-2">
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={() => {
                setTargetToDelete(null);
                setDeleteError(null);
              }}
            >
              Cancel
            </Button>
            <Button
              type="button"
              variant="danger"
              size="sm"
              isLoading={isDeleting}
              onClick={handleConfirmDelete}
            >
              Delete Target
            </Button>
          </div>
        </div>
      </Modal>

      {/* Subdomain Discovery Modal */}
      <Modal
        isOpen={Boolean(subdomainModalTarget)}
        onClose={() => {
          if (subdomainAbortRef.current) subdomainAbortRef.current.abort();
          setSubdomainModalTarget(null);
          setSubdomainError(null);
        }}
        title="Subdomain Discovery & Attack Surface Mapping"
        description={`Passive and active DNS/HTTP reconnaissance for ${subdomainModalTarget?.name}`}
      >
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 p-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-slate-300">
            <div className="min-w-0 flex-1">
              <span className="text-slate-400">Target Apex Domain:</span>{" "}
              <span className="font-mono font-semibold text-white break-all">{subdomainModalTarget?.url}</span>
            </div>
            <Button
              size="sm"
              variant="outline"
              disabled={isDiscoveringSubdomains}
              onClick={() => subdomainModalTarget && handleOpenSubdomainDiscovery(subdomainModalTarget)}
              className="text-xs px-2.5 gap-1.5 shrink-0"
            >
              <RefreshCw className={`w-3.5 h-3.5 text-brand-400 ${isDiscoveringSubdomains ? "animate-spin" : ""}`} />
              <span>{isDiscoveringSubdomains ? "Scanning DNS..." : "Re-scan"}</span>
            </Button>
          </div>

          {renderSubdomainContent(
            isDiscoveringSubdomains,
            subdomainError,
            discoveredSubdomains,
            targets,
            addingSubdomain,
            handleAddDiscoveredAsTarget
          )}

          <div className="flex items-center justify-end gap-2 pt-2 border-t border-navy-800">
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => setSubdomainModalTarget(null)}
            >
              Close
            </Button>
          </div>
        </div>
      </Modal>
    </div>
  );
}
