"use client";

import React, { useEffect, useState, Suspense } from "react";
import { useSearchParams } from "next/navigation";
import {
  Search,
  ChevronRight,
  RefreshCw,
  Download,
  Sparkles,
} from "lucide-react";
import { TopHeader } from "@/components/layout/TopHeader";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardContent } from "@/components/ui/Card";
import { VulnerabilityDrawer } from "@/components/ui/Drawer";
import { RemediationStudioModal } from "@/components/remediation/RemediationStudioModal";
import { VulnerabilityDto, VulnerabilityStatus } from "@/types";
import { formatDate } from "@/lib/utils";
import { useCurrentUser } from "@/hooks/useCurrentUser";
import { isAdminRole, isOperatorOrAdmin } from "@/config/rbac";

function renderVulnerabilityTableRows(
  isLoading: boolean,
  vulnerabilities: VulnerabilityDto[],
  canOperate: boolean,
  handleRowClick: (vuln: VulnerabilityDto) => void,
  handleOpenRemediation: (vuln: VulnerabilityDto) => void
) {
  if (isLoading) {
    return (
      <tr>
        <td colSpan={7} className="py-10 text-center text-slate-500">
          Loading vulnerability records...
        </td>
      </tr>
    );
  }

  if (vulnerabilities.length === 0) {
    return (
      <tr>
        <td colSpan={7} className="py-10 text-center text-slate-500">
          No matching vulnerabilities found.
        </td>
      </tr>
    );
  }

  return vulnerabilities.map((vuln) => (
    <tr
      key={vuln.id}
      onClick={() => handleRowClick(vuln)}
      className="hover:bg-navy-850/60 transition-colors cursor-pointer group"
    >
      <td className="py-3.5 px-5">
        <Badge variant={vuln.severity}>{vuln.severity}</Badge>
      </td>
      <td className="py-3.5 px-5">
        <div className="font-semibold text-white group-hover:text-brand-400 transition-colors">
          {vuln.title}
        </div>
        <div className="flex items-center gap-2 text-[11px] text-slate-400 mt-0.5 font-mono">
          {vuln.cisaKev && (
            <span
              title={vuln.kevDueDate ? `CISA KEV Due: ${vuln.kevDueDate}` : "Actively Exploited (CISA KEV)"}
              className="px-1.5 py-0.5 rounded text-[10px] font-bold uppercase bg-rose-500/20 text-rose-300 border border-rose-500/40"
            >
              CISA KEV
            </span>
          )}
          {vuln.cveId && (
            <span className="text-brand-400">{vuln.cveId}</span>
          )}
          {vuln.cweId && <span>{vuln.cweId}</span>}
        </div>
      </td>
      <td className="py-3.5 px-5 font-mono text-slate-300">
        <div className="flex items-center gap-1.5 max-w-xs truncate">
          <span className="px-1 py-0.2 rounded text-[10px] bg-navy-800 text-slate-400 border border-navy-700">
            {vuln.httpMethod}
          </span>
          <span className="truncate">{vuln.affectedUrl}</span>
        </div>
      </td>
      <td className="py-3.5 px-5 font-mono font-semibold text-slate-200">
        {vuln.cvssScore.toFixed(1)}
      </td>
      <td className="py-3.5 px-5">
        <Badge variant={vuln.status}>{vuln.status}</Badge>
      </td>
      <td className="py-3.5 px-5 text-slate-400">
        {formatDate(vuln.detectedAt)}
      </td>
      <td className="py-3.5 px-5 text-right">
        <div className="flex items-center justify-end gap-1.5">
          {canOperate && (
            <button
              onClick={(e) => {
                e.stopPropagation();
                handleOpenRemediation(vuln);
              }}
              className="text-brand-400 hover:text-white px-2 py-1 rounded hover:bg-brand-500/20 transition-colors inline-flex items-center gap-1 text-[11px] font-semibold border border-brand-500/30"
              title="Open 1-Click Remediation Studio"
            >
              <Sparkles className="w-3 h-3 text-brand-400" />
              <span>Auto-Fix</span>
            </button>
          )}
          <button
            onClick={(e) => {
              e.stopPropagation();
              handleRowClick(vuln);
            }}
            className="text-slate-400 hover:text-white p-1 rounded hover:bg-navy-800 transition-colors inline-flex items-center gap-1 text-[11px]"
          >
            <span>Review</span>
            <ChevronRight className="w-3.5 h-3.5" />
          </button>
        </div>
      </td>
    </tr>
  ));
}

function VulnerabilitiesContent() {
  const sessionUser = useCurrentUser();
  const canOperate = isOperatorOrAdmin(sessionUser.role);
  const canAdmin = isAdminRole(sessionUser.role);
  const searchParams = useSearchParams();
  const initialQ = searchParams.get("q") || "";
  const initialTargetId = searchParams.get("targetId") || "ALL";
  const initialSeverity = searchParams.get("severity") || "ALL";
  const initialStatus = searchParams.get("status") || "ALL";

  const [vulnerabilities, setVulnerabilities] = useState<VulnerabilityDto[]>([]);
  const [selectedVuln, setSelectedVuln] = useState<VulnerabilityDto | null>(null);
  const [isDrawerOpen, setIsDrawerOpen] = useState(false);
  const [remediationVuln, setRemediationVuln] = useState<VulnerabilityDto | null>(null);
  const [isRemediationOpen, setIsRemediationOpen] = useState(false);
  const [isLoading, setIsLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const activeFetchRef = React.useRef<AbortController | null>(null);

  const handleOpenRemediation = (vuln: VulnerabilityDto) => {
    setRemediationVuln(vuln);
    setIsRemediationOpen(true);
  };

  // Filters with initial sync from query params
  const [selectedSeverity, setSelectedSeverity] = useState<string>(initialSeverity);
  const [selectedStatus, setSelectedStatus] = useState<string>(initialStatus);
  const [selectedTargetId, setSelectedTargetId] = useState<string>(initialTargetId);
  const [targetsList, setTargetsList] = useState<{ id: string; name: string }[]>([]);
  const [searchQuery, setSearchQuery] = useState(initialQ);
  const [totalCounts, setTotalCounts] = useState({ all: 0, critical: 0, high: 0, medium: 0, low: 0 });

  const updateUrlParams = (newParams: { severity?: string; status?: string; targetId?: string; q?: string }) => {
    if (typeof window === "undefined") return;
    const params = new URLSearchParams(window.location.search);
    const sev = newParams.severity !== undefined ? newParams.severity : selectedSeverity;
    const stat = newParams.status !== undefined ? newParams.status : selectedStatus;
    const tgt = newParams.targetId !== undefined ? newParams.targetId : selectedTargetId;
    const query = newParams.q !== undefined ? newParams.q : searchQuery;

    if (sev && sev !== "ALL") params.set("severity", sev); else params.delete("severity");
    if (stat && stat !== "ALL") params.set("status", stat); else params.delete("status");
    if (tgt && tgt !== "ALL") params.set("targetId", tgt); else params.delete("targetId");
    if (query && query.trim()) params.set("q", query.trim()); else params.delete("q");

    const newUrl = params.toString() ? `/dashboard/vulnerabilities?${params.toString()}` : "/dashboard/vulnerabilities";
    window.history.replaceState(null, "", newUrl);
  };

  const fetchTargetsList = async () => {
    try {
      const res = await fetch("/api/targets");
      const data = await res.json();
      if (Array.isArray(data)) {
        setTargetsList(data.map((t: { id: string; name: string }) => ({ id: t.id, name: t.name })));
      }
    } catch (err) {
      console.error("Failed to load targets list", err);
    }
  };

  const fetchGlobalCounts = async () => {
    try {
      const res = await fetch("/api/vulnerabilities");
      const all: VulnerabilityDto[] = await res.json();
      if (Array.isArray(all)) {
        setTotalCounts({
          all: all.length,
          critical: all.filter((v) => v.severity === "CRITICAL").length,
          high: all.filter((v) => v.severity === "HIGH").length,
          medium: all.filter((v) => v.severity === "MEDIUM").length,
          low: all.filter((v) => v.severity === "LOW").length,
        });
      }
    } catch (err) {
      console.error("Failed to load global vulnerability counts", err);
    }
  };

  const fetchVulnerabilities = async (queryOverride?: string, externalSignal?: AbortSignal) => {
    activeFetchRef.current?.abort();
    const controller = new AbortController();
    activeFetchRef.current = controller;
    const signal = externalSignal ?? controller.signal;

    try {
      setIsLoading(true);
      setLoadError(null);
      const params = new URLSearchParams();
      if (selectedSeverity !== "ALL") params.append("severity", selectedSeverity);
      if (selectedStatus !== "ALL") params.append("status", selectedStatus);
      if (selectedTargetId !== "ALL") params.append("targetId", selectedTargetId);
      const activeQ = queryOverride !== undefined ? queryOverride : searchQuery;
      if (activeQ) params.append("q", activeQ);

      const res = await fetch(`/api/vulnerabilities?${params.toString()}`, { signal });
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }
      const data = await res.json();
      setVulnerabilities(Array.isArray(data) ? data : []);
    } catch (err) {
      if (err instanceof Error && err.name === "AbortError") return;
      console.error("Failed to load vulnerabilities", err);
      setLoadError(err instanceof Error ? err.message : "Failed to load vulnerabilities");
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    fetchTargetsList();
    fetchGlobalCounts();
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    const qFromUrl = searchParams.get("q") || "";
    const targetFromUrl = searchParams.get("targetId") || "ALL";

    if (targetFromUrl !== selectedTargetId) {
      setSelectedTargetId(targetFromUrl);
    }

    if (qFromUrl !== searchQuery) {
      setSearchQuery(qFromUrl);
      fetchVulnerabilities(qFromUrl, controller.signal);
    } else {
      fetchVulnerabilities(undefined, controller.signal);
    }
    return () => controller.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [searchParams, selectedSeverity, selectedStatus, selectedTargetId]);

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    updateUrlParams({ q: searchQuery });
    fetchVulnerabilities();
  };

  const handleRowClick = (vuln: VulnerabilityDto) => {
    setSelectedVuln(vuln);
    setIsDrawerOpen(true);
  };

  const handleStatusChange = async (vulnId: string, newStatus: VulnerabilityStatus) => {
    try {
      const res = await fetch("/api/vulnerabilities", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ id: vulnId, status: newStatus }),
      });
      if (res.ok) {
        setVulnerabilities((prev) =>
          prev.map((v) => (v.id === vulnId ? { ...v, status: newStatus } : v))
        );
        if (selectedVuln?.id === vulnId) {
          setSelectedVuln((prev) => (prev ? { ...prev, status: newStatus } : null));
        }
        await fetchGlobalCounts();
      }
    } catch (err) {
      console.error("Failed to update status", err);
    }
  };

  const handleDeleteVuln = async (vulnId: string) => {
    if (!confirm("Are you sure you want to permanently delete this vulnerability record?")) return;
    try {
      const res = await fetch(`/api/vulnerabilities?id=${vulnId}`, { method: "DELETE" });
      if (res.ok) {
        setVulnerabilities((prev) => prev.filter((v) => v.id !== vulnId));
        setIsDrawerOpen(false);
        setSelectedVuln(null);
        await fetchGlobalCounts();
      }
    } catch (err) {
      console.error("Failed to delete vulnerability", err);
    }
  };

  return (
    <div className="flex flex-col min-h-screen">
      <TopHeader
        title="Vulnerabilities & Findings Triage"
        description="Deep inspection of active security risks, CVE records, and HTTP proof-of-concept evidence"
      />

      <div className="p-6 space-y-6 flex-1">
        {loadError && (
          <div
            role="alert"
            className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300"
          >
            Failed to load vulnerabilities: {loadError}
          </div>
        )}

        {/* Severity Summary Filter Pills (Figma dash_2.png) */}
        <div className="flex items-center gap-2 overflow-x-auto pb-1">
          <button
            onClick={() => {
              setSelectedSeverity("ALL");
              updateUrlParams({ severity: "ALL" });
            }}
            className={`px-3 py-1.5 rounded-lg text-xs font-medium border transition-all ${
              selectedSeverity === "ALL"
                ? "bg-brand-600 border-brand-500 text-white font-semibold"
                : "bg-navy-900 border-navy-800 text-slate-300 hover:text-white"
            }`}
          >
            All Findings ({totalCounts.all})
          </button>
          <button
            onClick={() => {
              setSelectedSeverity("CRITICAL");
              updateUrlParams({ severity: "CRITICAL" });
            }}
            className={`px-3 py-1.5 rounded-lg text-xs font-medium border transition-all flex items-center gap-1.5 ${
              selectedSeverity === "CRITICAL"
                ? "bg-red-500/20 border-red-500 text-red-300 font-semibold"
                : "bg-navy-900 border-navy-800 text-slate-300 hover:text-red-400"
            }`}
          >
            <span className="w-2 h-2 rounded-full bg-red-500" />
            Critical ({totalCounts.critical})
          </button>
          <button
            onClick={() => {
              setSelectedSeverity("HIGH");
              updateUrlParams({ severity: "HIGH" });
            }}
            className={`px-3 py-1.5 rounded-lg text-xs font-medium border transition-all flex items-center gap-1.5 ${
              selectedSeverity === "HIGH"
                ? "bg-orange-500/20 border-orange-500 text-orange-300 font-semibold"
                : "bg-navy-900 border-navy-800 text-slate-300 hover:text-orange-400"
            }`}
          >
            <span className="w-2 h-2 rounded-full bg-orange-500" />
            High ({totalCounts.high})
          </button>
          <button
            onClick={() => {
              setSelectedSeverity("MEDIUM");
              updateUrlParams({ severity: "MEDIUM" });
            }}
            className={`px-3 py-1.5 rounded-lg text-xs font-medium border transition-all flex items-center gap-1.5 ${
              selectedSeverity === "MEDIUM"
                ? "bg-amber-500/20 border-amber-500 text-amber-300 font-semibold"
                : "bg-navy-900 border-navy-800 text-slate-300 hover:text-amber-400"
            }`}
          >
            <span className="w-2 h-2 rounded-full bg-amber-500" />
            Medium ({totalCounts.medium})
          </button>
          <button
            onClick={() => {
              setSelectedSeverity("LOW");
              updateUrlParams({ severity: "LOW" });
            }}
            className={`px-3 py-1.5 rounded-lg text-xs font-medium border transition-all flex items-center gap-1.5 ${
              selectedSeverity === "LOW"
                ? "bg-cyan-500/20 border-cyan-500 text-cyan-300 font-semibold"
                : "bg-navy-900 border-navy-800 text-slate-300 hover:text-cyan-400"
            }`}
          >
            <span className="w-2 h-2 rounded-full bg-cyan-500" />
            Low ({totalCounts.low})
          </button>
        </div>

        {/* Search & Filter Toolbar */}
        <div className="flex flex-col sm:flex-row items-center justify-between gap-3 bg-navy-900 p-4 rounded-xl border border-navy-800">
          <form onSubmit={handleSearchSubmit} className="relative w-full sm:w-80">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search CVE, finding title, URL..."
              className="w-full h-9 pl-9 pr-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-brand-500 transition-colors"
            />
          </form>

          <div className="flex items-center gap-2.5 w-full sm:w-auto flex-wrap">
            <select
              value={selectedTargetId}
              onChange={(e) => {
                setSelectedTargetId(e.target.value);
                updateUrlParams({ targetId: e.target.value });
              }}
              className="h-9 px-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-slate-300 focus:outline-none focus:border-brand-500 w-full sm:w-auto max-w-xs"
            >
              <option value="ALL">All Monitored Targets</option>
              {targetsList.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name}
                </option>
              ))}
            </select>

            <select
              value={selectedStatus}
              onChange={(e) => {
                setSelectedStatus(e.target.value);
                updateUrlParams({ status: e.target.value });
              }}
              className="h-9 px-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-slate-300 focus:outline-none focus:border-brand-500 w-full sm:w-auto"
            >
              <option value="ALL">All Statuses</option>
              <option value="OPEN">Open Only</option>
              <option value="IN_REVIEW">In Review</option>
              <option value="RESOLVED">Resolved</option>
              <option value="FALSE_POSITIVE">False Positive</option>
            </select>

            <Button
              size="sm"
              variant="outline"
              onClick={() => {
                const targetParam = selectedTargetId && selectedTargetId !== "ALL" ? `&targetId=${selectedTargetId}` : "";
                window.location.href = `/api/reports?format=csv${targetParam}`;
              }}
              className="h-9 gap-1.5 text-slate-300 hover:text-white"
            >
              <Download className="w-3.5 h-3.5 text-emerald-400" />
              <span>Export CSV</span>
            </Button>

            <Button
              size="sm"
              variant="outline"
              onClick={() => fetchVulnerabilities()}
              className="h-9 gap-1.5"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              <span>Refresh</span>
            </Button>
          </div>
        </div>

        {/* Findings Table */}
        <Card>
          <CardContent className="p-0 overflow-x-auto">
            <table className="w-full text-left text-xs text-slate-300">
              <thead className="bg-navy-950 text-slate-400 border-b border-navy-800 uppercase tracking-wider text-[10px]">
                <tr>
                  <th className="py-3 px-5">Severity</th>
                  <th className="py-3 px-5">Vulnerability Title &amp; CVE</th>
                  <th className="py-3 px-5">Affected Target Endpoint</th>
                  <th className="py-3 px-5">CVSS</th>
                  <th className="py-3 px-5">Status</th>
                  <th className="py-3 px-5">Detected</th>
                  <th className="py-3 px-5 text-right">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-navy-800">
                {renderVulnerabilityTableRows(isLoading, vulnerabilities, canOperate, handleRowClick, handleOpenRemediation)}
              </tbody>
            </table>
          </CardContent>
        </Card>
      </div>

      {/* Slide-over Drawer for Finding Details & Remediation (Figma dash_row2_1.png) */}
      <VulnerabilityDrawer
        isOpen={isDrawerOpen}
        onClose={() => setIsDrawerOpen(false)}
        vulnerability={selectedVuln}
        canVerify={canOperate}
        onStatusChange={canOperate ? handleStatusChange : undefined}
        onDelete={canAdmin ? handleDeleteVuln : undefined}
        onOpenRemediationStudio={canOperate ? handleOpenRemediation : undefined}
      />

      {/* Interactive 1-Click Remediation Studio Modal */}
      <RemediationStudioModal
        isOpen={isRemediationOpen}
        onClose={() => setIsRemediationOpen(false)}
        vulnerability={remediationVuln}
        onResolved={(id) => handleStatusChange(id, "RESOLVED")}
      />
    </div>
  );
}

export default function VulnerabilitiesPage() {
  return (
    <Suspense fallback={<div className="p-6 text-xs text-slate-500">Loading vulnerabilities...</div>}>
      <VulnerabilitiesContent />
    </Suspense>
  );
}
