"use client";

import React, { useEffect, useState, Suspense, useRef, useCallback } from "react";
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
import { Modal } from "@/components/ui/Modal";
import { RemediationStudioModal } from "@/components/remediation/RemediationStudioModal";
import { VulnerabilityDto, VulnerabilityStatus } from "@/types";
import { formatDate } from "@/lib/utils";
import { useCurrentUser } from "@/hooks/useCurrentUser";
import { isAdminRole, isOperatorOrAdmin, type RbacRole } from "@/config/rbac";
import { findingQuery, nextFindingFilters, parseFindingPage, readFindingFilters, MAX_FINDING_PAGE, type FindingFilters, type FindingPage } from "@/lib/dashboard/findingPage";

function renderVulnerabilityTableRows(
  isLoading: boolean,
  unavailable: boolean,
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
          {unavailable ? "Finding records unavailable. Retry to load this page." : "No records returned for this page."}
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
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                handleOpenRemediation(vuln);
              }}
              className="text-brand-400 hover:text-white min-h-[44px] sm:min-h-0 px-2.5 py-1 rounded hover:bg-brand-500/20 transition-colors inline-flex items-center gap-1 text-[11px] font-semibold border border-brand-500/30"
              title="Review remediation options"
            >
              <Sparkles className="w-3 h-3 text-brand-400" />
              <span>Remediation</span>
            </button>
          )}
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation();
              handleRowClick(vuln);
            }}
            className="text-slate-400 hover:text-white min-h-[44px] sm:min-h-0 px-2 py-1 rounded hover:bg-navy-800 transition-colors inline-flex items-center gap-1 text-[11px]"
          >
            <span>Review</span>
            <ChevronRight className="w-3.5 h-3.5" />
          </button>
        </div>
      </td>
    </tr>
  ));
}

function FindingsScope() {
  const sessionUser = useCurrentUser();
  const params = useSearchParams();
  const filters = readFindingFilters(new URLSearchParams(params.toString()));
  const scopeKey = findingQuery(filters).toString();
  const previousScope = useRef(scopeKey);
  useEffect(() => {
    if (previousScope.current !== scopeKey) {
      previousScope.current = scopeKey;
      document.getElementById("finding-page-summary")?.focus();
    }
  }, [scopeKey]);
  if (!sessionUser.loaded) return <p role="status" className="p-6 text-sm text-slate-400">Loading workspace findings…</p>;
  if (!sessionUser.workspaceId) return <p role="alert" className="p-6 text-sm text-slate-300">Workspace context unavailable. Sign in again.</p>;

  // Scope changes dispose the previous requests, dialogs and export state.
  const contentKey = JSON.stringify([sessionUser.workspaceId, sessionUser.email, sessionUser.role, scopeKey]);
  return <VulnerabilitiesContent key={contentKey} filters={filters} role={sessionUser.role} />;
}

function VulnerabilitiesContent({ filters, role }: Readonly<{ filters: FindingFilters; role: RbacRole }>) {
  const canOperate = isOperatorOrAdmin(role);
  const canAdmin = isAdminRole(role);
  const { severity: selectedSeverity, status: selectedStatus, targetId: selectedTargetId } = filters;
  const [pageData, setPageData] = useState<FindingPage | null>(null);
  const vulnerabilities = pageData?.items ?? [];
  const [selectedVuln, setSelectedVuln] = useState<VulnerabilityDto | null>(null);
  const [isDrawerOpen, setIsDrawerOpen] = useState(false);
  const [remediationVuln, setRemediationVuln] = useState<VulnerabilityDto | null>(null);
  const [isRemediationOpen, setIsRemediationOpen] = useState(false);
  const [isLoading, setIsLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [targetFilterError, setTargetFilterError] = useState<string | null>(null);
  const [vulnPendingDelete, setVulnPendingDelete] = useState<string | null>(null);
  const [isDeletingVuln, setIsDeletingVuln] = useState(false);
  const [isMutating, setIsMutating] = useState(false);
  const [isExporting, setIsExporting] = useState(false);
  const [targetsList, setTargetsList] = useState<{ id: string; name: string }[]>([]);
  const [searchQuery, setSearchQuery] = useState(filters.q);
  const [refresh, setRefresh] = useState(0);
  const lifetimeRef = useRef<AbortController | null>(null);
  const pageQuery = findingQuery(filters, "paginated").toString();

  const handleOpenRemediation = (vuln: VulnerabilityDto) => {
    setRemediationVuln(vuln);
    setIsRemediationOpen(true);
  };

  const updateUrlParams = (changes: Partial<FindingFilters>) => {
    const next = findingQuery(nextFindingFilters(filters, changes)).toString();
    window.history.pushState(null, "", next ? `/dashboard/vulnerabilities?${next}` : "/dashboard/vulnerabilities");
  };

  const reload = useCallback(() => setRefresh(value => value + 1), []);

  useEffect(() => {
    const controller = new AbortController();
    lifetimeRef.current = controller;
    const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)]);
    fetch("/api/targets", { signal, cache: "no-store" })
      .then(async res => {
        if (!res.ok) throw new Error("Targets unavailable");
        const data = await res.json();
        if (!Array.isArray(data) || !data.every(t => typeof t?.id === "string" && typeof t?.name === "string")) {
          throw new Error("Invalid target records");
        }
        signal.throwIfAborted();
        setTargetsList(data);
      })
      .catch(() => {
        if (!controller.signal.aborted) setTargetFilterError("Target choices unavailable. The requested filter is preserved.");
      });
    return () => controller.abort();
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)]);
    setIsLoading(true);
    setPageData(null);
    setLoadError(null);
    fetch(`/api/vulnerabilities?${pageQuery}`, { signal, cache: "no-store" })
      .then(async res => {
        if (controller.signal.aborted) return;
        if (res.status === 401) {
          window.location.assign("/login");
          return;
        }
        if (!res.ok) throw new Error("Finding records unavailable");
        const data = parseFindingPage(await res.json(), readFindingFilters(new URLSearchParams(pageQuery)));
        signal.throwIfAborted();
        setPageData(data);
      })
      .catch(() => {
        if (!controller.signal.aborted) setLoadError("Could not retrieve this finding page.");
      })
      .finally(() => {
        if (!controller.signal.aborted) setIsLoading(false);
      });
    return () => controller.abort();
  }, [pageQuery, refresh]);

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const q = searchQuery.trim();
    if (q === filters.q && filters.page === 1) reload();
    else updateUrlParams({ q });
  };

  const handleRowClick = (vuln: VulnerabilityDto) => {
    setSelectedVuln(vuln);
    setIsDrawerOpen(true);
  };

  const handleStatusChange = async (vulnId: string, newStatus: VulnerabilityStatus) => {
    if (isMutating || isDeletingVuln) return;
    const controller = lifetimeRef.current;
    if (!controller || controller.signal.aborted) return;
    setIsMutating(true);
    setActionError(null);
    try {
      const res = await fetch("/api/vulnerabilities", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        signal: AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)]),
        body: JSON.stringify({ id: vulnId, status: newStatus }),
      });
      if (!res.ok) throw new Error("Status update was not confirmed.");
    } catch {
      if (!controller.signal.aborted) setActionError("Status update outcome not confirmed. Review the refreshed records before retrying.");
    } finally {
      if (!controller.signal.aborted) {
        setIsDrawerOpen(false);
        setSelectedVuln(null);
        setIsMutating(false);
        reload();
      }
    }
  };

  const handleDeleteVuln = (vulnId: string) => setVulnPendingDelete(vulnId);

  const confirmDeleteVuln = async () => {
    if (!vulnPendingDelete || isDeletingVuln || isMutating) return;
    const controller = lifetimeRef.current;
    if (!controller || controller.signal.aborted) return;
    setIsDeletingVuln(true);
    setActionError(null);
    try {
      const res = await fetch(`/api/vulnerabilities?id=${encodeURIComponent(vulnPendingDelete)}`, {
        method: "DELETE", signal: AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)]),
      });
      if (!res.ok) throw new Error("Deletion was not confirmed.");
    } catch {
      if (!controller.signal.aborted) setActionError("Deletion outcome not confirmed. Review the refreshed records before retrying.");
    } finally {
      if (!controller.signal.aborted) {
        setIsDrawerOpen(false);
        setSelectedVuln(null);
        setVulnPendingDelete(null);
        setIsDeletingVuln(false);
        reload();
      }
    }
  };

  const handleExportCsv = async () => {
    if (!pageData || isExporting) return;
    const controller = lifetimeRef.current;
    if (!controller || controller.signal.aborted) return;
    setIsExporting(true);
    setActionError(null);
    try {
      const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)]);
      const res = await fetch(`/api/vulnerabilities?${findingQuery(filters, "csv")}`, { signal, cache: "no-store" });
      if (!res.ok || !res.headers.get("content-type")?.includes("text/csv")) throw new Error("Export unavailable");
      const csv = await res.blob();
      signal.throwIfAborted();
      const current = readFindingFilters(new URLSearchParams(window.location.search));
      if (findingQuery(current).toString() !== findingQuery(filters).toString()) return;
      const url = URL.createObjectURL(csv);
      const a = document.createElement("a");
      a.href = url;
      a.download = `veydris-findings-page-${filters.page}-${new Date().toISOString().slice(0, 10)}.csv`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch {
      if (!controller.signal.aborted) setActionError("Could not export this finding page.");
    } finally {
      if (!controller.signal.aborted) setIsExporting(false);
    }
  };

  return (
    <div className="flex flex-col min-h-screen">
      <TopHeader workflow="vulnerabilities"
        title="Vulnerabilities & Findings Triage"
        description="Review recorded findings, triage dispositions and available supporting evidence"
        glossaryKey="cvss"
      />

      <div className="p-4 sm:p-6 space-y-6 flex-1">
        {loadError && (
          <div
            role="alert"
            className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300 flex items-center justify-between gap-2"
          >
            <span>{loadError}</span>
            <Button size="sm" variant="outline" onClick={reload}>
              Retry
            </Button>
          </div>
        )}
        {actionError && <p role="alert" className="text-xs text-amber-300">{actionError}</p>}
        {targetFilterError && (
          <div className="p-2.5 rounded-lg bg-amber-500/10 border border-amber-500/30 text-xs text-amber-300">
            {targetFilterError}
          </div>
        )}

        {/* Severity filters */}
        <div className="flex items-center gap-2 overflow-x-auto pb-1">
          <button
            type="button"
            aria-pressed={selectedSeverity === "ALL"}
            onClick={() => {
              updateUrlParams({ severity: "ALL" });
            }}
            className={`min-h-[44px] sm:min-h-0 px-3 py-1.5 rounded-lg text-xs font-medium border transition-all whitespace-nowrap ${
              selectedSeverity === "ALL"
                ? "bg-brand-600 border-brand-500 text-white font-semibold"
                : "bg-navy-900 border-navy-800 text-slate-300 hover:text-white"
            }`}
          >
            All severities
          </button>
          <button
            type="button"
            aria-pressed={selectedSeverity === "CRITICAL"}
            onClick={() => {
              updateUrlParams({ severity: "CRITICAL" });
            }}
            className={`min-h-[44px] sm:min-h-0 px-3 py-1.5 rounded-lg text-xs font-medium border transition-all flex items-center gap-1.5 whitespace-nowrap ${
              selectedSeverity === "CRITICAL"
                ? "bg-red-500/20 border-red-500 text-red-300 font-semibold"
                : "bg-navy-900 border-navy-800 text-slate-300 hover:text-red-400"
            }`}
          >
            <span className="w-2 h-2 rounded-full bg-red-500" />
            Critical
          </button>
          <button
            type="button"
            aria-pressed={selectedSeverity === "HIGH"}
            onClick={() => {
              updateUrlParams({ severity: "HIGH" });
            }}
            className={`min-h-[44px] sm:min-h-0 px-3 py-1.5 rounded-lg text-xs font-medium border transition-all flex items-center gap-1.5 whitespace-nowrap ${
              selectedSeverity === "HIGH"
                ? "bg-orange-500/20 border-orange-500 text-orange-300 font-semibold"
                : "bg-navy-900 border-navy-800 text-slate-300 hover:text-orange-400"
            }`}
          >
            <span className="w-2 h-2 rounded-full bg-orange-500" />
            High
          </button>
          <button
            type="button"
            aria-pressed={selectedSeverity === "MEDIUM"}
            onClick={() => {
              updateUrlParams({ severity: "MEDIUM" });
            }}
            className={`min-h-[44px] sm:min-h-0 px-3 py-1.5 rounded-lg text-xs font-medium border transition-all flex items-center gap-1.5 whitespace-nowrap ${
              selectedSeverity === "MEDIUM"
                ? "bg-amber-500/20 border-amber-500 text-amber-300 font-semibold"
                : "bg-navy-900 border-navy-800 text-slate-300 hover:text-amber-400"
            }`}
          >
            <span className="w-2 h-2 rounded-full bg-amber-500" />
            Medium
          </button>
          <button
            type="button"
            aria-pressed={selectedSeverity === "LOW"}
            onClick={() => {
              updateUrlParams({ severity: "LOW" });
            }}
            className={`min-h-[44px] sm:min-h-0 px-3 py-1.5 rounded-lg text-xs font-medium border transition-all flex items-center gap-1.5 whitespace-nowrap ${
              selectedSeverity === "LOW"
                ? "bg-cyan-500/20 border-cyan-500 text-cyan-300 font-semibold"
                : "bg-navy-900 border-navy-800 text-slate-300 hover:text-cyan-400"
            }`}
          >
            <span className="w-2 h-2 rounded-full bg-cyan-500" />
            Low
          </button>
          <button type="button" aria-pressed={selectedSeverity === "INFO"} onClick={() => updateUrlParams({ severity: "INFO" })} className={`min-h-[44px] sm:min-h-0 px-3 py-1.5 rounded-lg border text-xs whitespace-nowrap ${selectedSeverity === "INFO" ? "bg-slate-700 border-slate-500 text-white" : "bg-navy-900 border-navy-800 text-slate-300"}`}>Informational</button>
        </div>
        {/* Search & Filter Toolbar */}
        <div className="flex flex-col sm:flex-row items-center justify-between gap-3 bg-navy-900 p-4 rounded-xl border border-navy-800">
          <form onSubmit={handleSearchSubmit} className="relative w-full sm:w-80 flex gap-2">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              aria-label="Search vulnerabilities by CVE, title, or URL"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search CVE, finding title, URL..."
              className="min-w-0 w-full h-10 sm:h-9 pl-9 pr-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-brand-500 transition-colors"
            />
            <Button type="submit" size="sm" variant="outline">Search</Button>
          </form>

          <div className="flex items-center gap-2.5 w-full sm:w-auto flex-wrap">
            <select
              aria-label="Filter by monitored target"
              value={selectedTargetId}
              onChange={(e) => {
                updateUrlParams({ targetId: e.target.value });
              }}
              className="h-10 sm:h-9 px-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-slate-300 focus:outline-none focus:border-brand-500 w-full sm:w-auto max-w-xs"
            >
              <option value="ALL">All registered targets</option>
              {selectedTargetId !== "ALL" && !targetsList.some(t => t.id === selectedTargetId) && (
                <option value={selectedTargetId}>Requested target (not in loaded choices)</option>
              )}
              {targetsList.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name}
                </option>
              ))}
            </select>

            <select
              aria-label="Filter by vulnerability status"
              value={selectedStatus}
              onChange={(e) => {
                updateUrlParams({ status: e.target.value });
              }}
              className="h-10 sm:h-9 px-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-slate-300 focus:outline-none focus:border-brand-500 w-full sm:w-auto"
            >
              <option value="ALL">All Statuses</option>
              <option value="OPEN">Open Only</option>
              <option value="IN_REVIEW">In Review</option>
              <option value="RESOLVED">Recorded resolution</option>
              <option value="FALSE_POSITIVE">False Positive</option>
            </select>

            <Button
              size="sm"
              variant="outline"
              onClick={handleExportCsv}
              disabled={!pageData || isLoading || isMutating || isDeletingVuln || pageData.items.length === 0}
              isLoading={isExporting}
              className="gap-1.5 text-slate-300 hover:text-white"
            >
              <Download className="w-3.5 h-3.5 text-emerald-400" />
              <span>Export page CSV</span>
            </Button>

            <Button
              size="sm"
              variant="outline"
              onClick={reload}
              className="h-9 gap-1.5"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              <span>Refresh</span>
            </Button>
          </div>
        </div>

        <p className="text-xs text-slate-400">Statuses record triage decisions, not independently verified fixes. Automatic verification is paused.</p>
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-300">
          <span id="finding-page-summary" tabIndex={-1} aria-live="polite">{pageData ? `${pageData.items.length} records on page ${filters.page} · ${pageData.total} matching records reported` : "Record count unavailable until loaded"}</span>
          <div className="flex gap-2">
            <Button size="sm" variant="outline" disabled={filters.page === 1 || isMutating || isDeletingVuln} onClick={() => updateUrlParams({ page: filters.page - 1 })}>Previous page</Button>
            <Button size="sm" variant="outline" disabled={!pageData || filters.page >= pageData.totalPages || filters.page >= MAX_FINDING_PAGE || isMutating || isDeletingVuln} onClick={() => updateUrlParams({ page: filters.page + 1 })}>Next page</Button>
          </div>
        </div>
        <p className="text-xs text-slate-400">Export re-queries this committed filter and page (up to 50 records). Concurrent changes may affect results. Navigate up to 1,000 pages; narrow filters for larger inventories. Target choices show the first 100 registered targets.</p>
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
                  <th className="py-3 px-5">Triage status</th>
                  <th className="py-3 px-5">Detected</th>
                  <th className="py-3 px-5 text-right">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-navy-800">
                {renderVulnerabilityTableRows(isLoading, Boolean(loadError), vulnerabilities, canOperate, handleRowClick, handleOpenRemediation)}
              </tbody>
            </table>
          </CardContent>
        </Card>
      </div>

      {/* Finding details and remediation */}
      <VulnerabilityDrawer
        isOpen={isDrawerOpen}
        onClose={() => setIsDrawerOpen(false)}
        vulnerability={selectedVuln}
        onStatusChange={canOperate && !isMutating && !isDeletingVuln ? handleStatusChange : undefined}
        onDelete={canAdmin && !isMutating && !isDeletingVuln ? handleDeleteVuln : undefined}
        onOpenRemediationStudio={canOperate ? handleOpenRemediation : undefined}
      />

      {/* Remediation review modal */}
      <RemediationStudioModal
        isOpen={isRemediationOpen}
        onClose={() => setIsRemediationOpen(false)}
        vulnerability={remediationVuln}
      />

      <Modal
        isOpen={Boolean(vulnPendingDelete)}
        onClose={() => setVulnPendingDelete(null)}
        title="Delete Vulnerability Record"
        description="Permanently remove this vulnerability finding from your workspace history."
      >
        <div className="space-y-4">
          <p className="text-xs text-slate-300 leading-relaxed">
            Are you sure you want to permanently delete this vulnerability record? This action cannot be undone.
          </p>
          <div className="flex items-center justify-end gap-2">
            <Button variant="ghost" size="sm" onClick={() => setVulnPendingDelete(null)}>
              Cancel
            </Button>
            <Button variant="danger" size="sm" isLoading={isDeletingVuln} onClick={confirmDeleteVuln}>
              Delete Finding
            </Button>
          </div>
        </div>
      </Modal>
    </div>
  );
}

export default function VulnerabilitiesPage() {
  return (
    <Suspense fallback={<div className="p-6 text-xs text-slate-500">Loading vulnerabilities...</div>}>
      <FindingsScope />
    </Suspense>
  );
}
