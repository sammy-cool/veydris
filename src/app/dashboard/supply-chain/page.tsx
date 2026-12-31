"use client";

import React, { useState, useEffect, useCallback, useRef } from "react";
import { TopHeader } from "@/components/layout/TopHeader";
import { Card } from "@/components/ui/Card";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { useCurrentUser, type CurrentUserSession } from "@/hooks/useCurrentUser";
import { isOperatorOrAdmin } from "@/config/rbac";
import {
  PackageCheck,
  Download,
  RefreshCw,
  ShieldAlert,
  Info,
  Search,
  Upload,
} from "lucide-react";

import { SAMPLE_MANIFESTS, isPracticeManifest } from "@/lib/practiceManifest";

interface SbomComponentDto {
  name: string;
  version: string;
  purl: string;
  scope: "required" | "optional";
  license?: string;
  direct: boolean;
  versionUnresolved?: boolean;
}

interface SupplyChainVulnDto {
  id: string;
  cveId: string;
  packageName: string;
  installedVersion: string;
  fixedVersion: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  cvssScore: number;
  cweId: string;
  title: string;
  description: string;
  upgradeCommand: string;
  source: string;
  cisaKev?: boolean;
  kevDueDate?: string;
}

interface SupplyChainResponse {
  previewOnly?: boolean;
  projectName: string;
  projectVersion: string;
  auditedAt: string;
  summary: {
    totalComponents: number;
    vulnerableComponents: number;
    totalVulnerabilities: number;
    criticalCount: number;
    highCount: number;
    mediumCount: number;
    lowCount: number;
    owaspA06Status: "NOT_ASSESSED" | "WARN" | "FAIL";
    osvLiveQueried: boolean;
  };
  osvEvidence: { status: string; totalComponents: number; queriedComponents: number; references: Array<{ packageName: string; version: string; advisoryId: string }> };
  components: SbomComponentDto[];
  vulnerabilities: SupplyChainVulnDto[];
  cyclonedxSbom: Record<string, unknown>;
}

type Ecosystem = "npm" | "pypi" | "go";

const MANIFEST_FILENAME_BY_ECOSYSTEM: Record<Ecosystem, string> = {
  npm: "package.json",
  pypi: "requirements.txt",
  go: "go.mod",
};

function getA06BadgeVariant(status: "NOT_ASSESSED" | "WARN" | "FAIL") {
  if (status === "NOT_ASSESSED") return "neutral" as const;
  if (status === "WARN") return "MEDIUM" as const;
  return "CRITICAL" as const;
}

export default function SupplyChainPage() {
  const sessionUser = useCurrentUser();
  if (!sessionUser.loaded) return <p role="status" className="p-6 text-slate-400">Loading workspace supply chain…</p>;
  if (!sessionUser.workspaceId) return <p role="alert" className="p-6 text-slate-300">Workspace context unavailable. Sign in again.</p>;
  const sessionKey = JSON.stringify([sessionUser.workspaceId, sessionUser.email, sessionUser.role]);
  return <SupplyChainWorkspace key={sessionKey} sessionUser={sessionUser} />;
}

function SupplyChainWorkspace({ sessionUser }: Readonly<{ sessionUser: CurrentUserSession }>) {
  const auditController = useRef<AbortController | null>(null);
  const canOperate = isOperatorOrAdmin(sessionUser.role);
  const [audit, setAudit] = useState<SupplyChainResponse | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [liveOsv, setLiveOsv] = useState(false);
  const [ecosystem, setEcosystem] = useState<Ecosystem>("npm");
  const [manifestInput, setManifestInput] = useState("");
  const [componentSearch, setComponentSearch] = useState("");
  const [activeView, setActiveView] = useState<"vulnerabilities" | "components">("vulnerabilities");
  const [targets, setTargets] = useState<Array<{ id: string; name: string }>>([]);
  const [selectedTargetId, setSelectedTargetId] = useState("");
  const [promotionMsg, setPromotionMsg] = useState<string | null>(null);
  const [reviewedPayload, setReviewedPayload] = useState<{ ecosystem: Ecosystem; manifestJson?: object; rawManifestText?: string; liveOsvLookup: boolean } | null>(null);
  const [auditSource, setAuditSource] = useState<"workspace" | "custom">("workspace");

  useEffect(() => {
    const controller = new AbortController();
    fetch("/api/targets", { signal: controller.signal })
      .then(async (r) => {
        if (!r.ok) {
          const errData = await r.json().catch(() => null);
          throw new Error(errData?.error || `Failed to load targets (HTTP ${r.status}).`);
        }
        return r.json().catch(() => []);
      })
      .then((list) => {
        if (!controller.signal.aborted && Array.isArray(list)) {
          setTargets(list);
        }
      })
      .catch((err) => {
        if (controller.signal.aborted || (err instanceof Error && err.name === "AbortError")) return;
        setError(err instanceof Error ? err.message : "Failed to load monitored targets.");
      });
    return () => controller.abort();
  }, []);

  const loadWorkspaceAudit = useCallback(async () => {
    const signal = auditController.current?.signal;
    setIsLoading(true);
    setError(null);
    try {
      const res = await fetch("/api/supply-chain", { signal });
      if (signal?.aborted) return;
      if (res.status === 401) {
        window.location.assign("/login");
        return;
      }
      const data = await res.json().catch(() => null);
      if (signal?.aborted) return;
      if (!res.ok) throw new Error(data?.error || `Failed to load supply chain audit (HTTP ${res.status}).`);
      setAuditSource("workspace");
      setReviewedPayload(null);
      setAudit(data);
    } catch (err: unknown) {
      if (signal?.aborted) return;
      if (err instanceof Error && err.name === "AbortError") return;
      setError(err instanceof Error ? err.message : "Failed to load audit");
    } finally {
      if (!signal?.aborted) setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    auditController.current = controller;
    loadWorkspaceAudit();
    return () => controller.abort();
  }, [loadWorkspaceAudit]);

  function buildAuditPayload() {
    if (ecosystem === "npm") {
      let parsedManifest: unknown;
      try {
        parsedManifest = JSON.parse(manifestInput);
      } catch {
        throw new Error("Invalid package.json syntax: please provide valid JSON.");
      }
      if (!parsedManifest || typeof parsedManifest !== "object" || Array.isArray(parsedManifest)) {
        throw new Error("Invalid package.json format: expected a JSON object.");
      }
      return { ecosystem, manifestJson: parsedManifest, liveOsvLookup: liveOsv };
    }
    return { ecosystem, rawManifestText: manifestInput, liveOsvLookup: liveOsv };
  }

  const handleCustomManifestAudit = async () => {
    const signal = auditController.current?.signal;
    setIsLoading(true);
    setError(null);
    setPromotionMsg(null);
    setReviewedPayload(null);
    setSelectedTargetId("");
    try {
      const payload = buildAuditPayload();
      const res = await fetch("/api/supply-chain", {
        method: "POST",
        signal,
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await res.json().catch(() => null);
      if (signal?.aborted) return;
      if (!res.ok) throw new Error(data?.error || "Custom manifest audit failed");
      setAuditSource("custom");
      if (!data.previewOnly && !isPracticeManifest(payload)) {
        setReviewedPayload(payload);
      }
      setAudit(data);
    } catch (err: unknown) {
      if (signal?.aborted) return;
      setError(err instanceof Error ? err.message : "Invalid manifest input");
    } finally {
      if (!signal?.aborted) setIsLoading(false);
    }
  };

  const handlePromoteToBacklog = async () => {
    if (!selectedTargetId || !audit || !reviewedPayload) return;
    const signal = auditController.current?.signal;
    setIsLoading(true);
    setError(null);
    setPromotionMsg(null);
    try {
      const res = await fetch("/api/supply-chain", {
        method: "POST",
        signal,
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ...reviewedPayload,
          liveOsvLookup: false,
          targetId: selectedTargetId,
          promoteToBacklog: true,
        }),
      });
      const data = await res.json().catch(() => null);
      if (signal?.aborted) return;
      if (!res.ok) throw new Error(data?.error || `Failed to promote CVEs to backlog (HTTP ${res.status}).`);
      const p = data.promotion;
      if (p) {
        setPromotionMsg(
          `Recorded ${p.promotedCount} offline advisory matches (${p.skippedCount} already tracked). Deployment provenance remains unverified.`
        );
      }
    } catch (err: unknown) {
      if (signal?.aborted) return;
      setError(err instanceof Error ? err.message : "Promotion failed");
    } finally {
      if (!signal?.aborted) setIsLoading(false);
    }
  };

  const handleDownloadCycloneDx = () => {
    if (!audit?.cyclonedxSbom) return;
    const blob = new Blob([JSON.stringify(audit.cyclonedxSbom, null, 2)], {
      type: "application/vnd.cyclonedx+json;charset=utf-8",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${audit.projectName || "veydris"}-sbom.cdx.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const filteredComponents = (audit?.components || []).filter(
    (c) =>
      c.name.toLowerCase().includes(componentSearch.toLowerCase()) ||
      c.purl.toLowerCase().includes(componentSearch.toLowerCase())
  );

  return (
    <div className="min-h-screen bg-navy-950 text-slate-100">
      <TopHeader workflow="supply-chain"
        title="SBOM & Supply Chain Security (OWASP A06)"
        description="CycloneDX v1.5 Software Bill of Materials & CVE dependency auditing"
        glossaryKey="sbom"
      />

      <div className="p-4 sm:p-6 lg:p-8 max-w-7xl mx-auto space-y-6">
        {/* Controls */}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-3">
            <Button
              onClick={loadWorkspaceAudit}
              disabled={isLoading}
              className="gap-2 min-h-[44px]"
            >
              <RefreshCw className={`w-4 h-4 ${isLoading ? "animate-spin" : ""}`} />
              <span>Audit Current Workspace</span>
            </Button>
            <label className="inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer min-h-[44px] px-2">
              <input
                type="checkbox"
                checked={liveOsv}
                disabled={!canOperate || isLoading}
                onChange={(e) => setLiveOsv(e.target.checked)}
                className="rounded border-navy-700 bg-navy-900 text-brand-500"
              />
              <span>Send custom package names and versions to OSV.dev (optional)</span>
            </label>
          </div>

          <Button
            variant="outline"
            onClick={handleDownloadCycloneDx}
            disabled={!audit || audit.previewOnly}
            className="gap-2 min-h-[44px] border-navy-700"
          >
            <Download className="w-4 h-4" />
            <span>Export versioned components (CycloneDX)</span>
          </Button>
        </div>

        {!canOperate && (
          <div className="p-3 rounded-xl border border-amber-500/30 bg-amber-500/10 text-xs text-amber-200">
            Read-only <span className="font-mono font-semibold">{sessionUser.role}</span> access: workspace inventory and versioned component exports remain available; custom manifest review requires OPERATOR or ADMIN role.
          </div>
        )}
        {error && (
          <div role="alert" className="p-4 rounded-xl border border-rose-500/40 bg-rose-950/40 text-xs text-rose-300">
            {error}
          </div>
        )}
        {promotionMsg && (
          <div className="p-4 rounded-xl border border-emerald-500/40 bg-emerald-950/40 text-xs text-emerald-300">
            {promotionMsg}
          </div>
        )}

        {/* KPI Cards */}
        {isLoading && !audit && (
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4" aria-busy="true">
            {[1, 2, 3, 4].map((slot) => (
              <Card key={slot} className="p-4 space-y-2 animate-pulse">
                <div className="h-3 w-28 rounded bg-navy-800" />
                <div className="h-7 w-16 rounded bg-navy-800" />
                <div className="h-3 w-36 rounded bg-navy-800" />
              </Card>
            ))}
          </div>
        )}
        {audit?.previewOnly && <p role="status" className="rounded-lg border border-amber-400/40 p-3 text-sm text-amber-200">Practice manifest. No live lookup or backlog entry was made. Paste your own manifest and run the audit again to enable export.</p>}
        {audit && (
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <Card className="p-4 space-y-1">
              <div className="flex items-center justify-between gap-2">
                <p className="text-xs text-slate-400">Parsed components</p>
                <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-navy-900 border border-navy-800 text-brand-300">
                  {audit.previewOnly ? "Practice only" : { custom: "Custom Manifest", workspace: "Workspace" }[auditSource]}
                </span>
              </div>
              <p className="text-2xl font-bold text-white">{audit.summary.totalComponents}</p>
              <p className="text-[11px] text-slate-400 font-mono truncate">{audit.projectName}@{audit.projectVersion}</p>
              <p className="text-[11px] text-slate-400">{audit.components.filter(c => c.versionUnresolved).length} unresolved versions excluded from export</p>
            </Card>
            <Card className="p-4 space-y-1">
              <p className="text-xs text-slate-400">Package-version matches</p>
              <p className="text-2xl font-bold text-amber-400">{audit.summary.vulnerableComponents}</p>
              <p className="text-[11px] text-slate-400">{audit.summary.totalVulnerabilities} total advisories</p>
            </Card>
            <Card className="p-4 space-y-1">
              <p className="text-xs text-slate-400">Critical / High CVEs</p>
              <p className="text-2xl font-bold text-rose-400">
                {audit.summary.criticalCount} / {audit.summary.highCount}
              </p>
              <p className="text-[11px] text-slate-400">Medium: {audit.summary.mediumCount}</p>
            </Card>
            <Card className="p-4 space-y-1">
              <p className="text-xs text-slate-400">Legacy A06 review signal</p>
              <div className="pt-1">
                <Badge variant={getA06BadgeVariant(audit.summary.owaspA06Status)}>
                  {audit.summary.owaspA06Status === "NOT_ASSESSED" ? "Not assessed" : "Review required"}
                </Badge>
              </div>
              <p className="text-[11px] text-slate-400">
                Limited offline advisory matrix
              </p>
            </Card>
          </div>
        )}

        {/* Custom Manifest Scanner */}
        <Card className="p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-bold text-white flex items-center gap-2">
                <Upload className="w-4 h-4 text-brand-400" />
                <span>Audit Polyglot Manifest (npm / PyPI / Go)</span>
              </h2>
              <p className="text-xs text-slate-400">
                Paste a manifest to inspect limited advisory matches. Input may contain declared rather than installed versions. Recognized unresolved ranges are excluded from advisory matching and the SBOM export. Sample text is illustrative; review scope before recording any match.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <select
                aria-label="Select dependency ecosystem"
                value={ecosystem}
                disabled={isLoading}
                onChange={(e) => {
                  const nextEco = e.target.value as Ecosystem;
                  setEcosystem(nextEco);
                  setReviewedPayload(null);
                  const isUnmodifiedSample = Object.values(SAMPLE_MANIFESTS).some(
                    (sample) => sample.trim() === manifestInput.trim()
                  );
                  if (isUnmodifiedSample) {
                    setManifestInput(SAMPLE_MANIFESTS[nextEco]);
                  }
                }}
                className="rounded-lg border border-navy-800 bg-navy-950 px-3 py-2 text-xs text-slate-200 min-h-[44px]"
              >
                <option value="npm">Node.js (package.json)</option>
                <option value="pypi">Python (requirements.txt)</option>
                <option value="go">Go (go.mod)</option>
              </select>
              {!manifestInput.trim() && (
                <Button size="sm" variant="outline" disabled={isLoading}
                  onClick={() => setManifestInput(SAMPLE_MANIFESTS[ecosystem])}>
                  Load sample manifest
                </Button>
              )}
              <Button
                onClick={handleCustomManifestAudit}
                disabled={!canOperate || isLoading || !manifestInput.trim()}
                title={!canOperate ? "OPERATOR or ADMIN role required to run custom manifest audits" : undefined}
                size="sm"
                className="min-h-[44px]"
              >
                Run Manifest Audit
              </Button>
            </div>
          </div>
          <textarea
            placeholder="Paste your manifest here or choose Load sample manifest"
            value={manifestInput}
            disabled={isLoading}
            onChange={(e) => { setManifestInput(e.target.value); setReviewedPayload(null); }}
            rows={6}
            aria-label={`Custom ${MANIFEST_FILENAME_BY_ECOSYSTEM[ecosystem]} manifest`}
            className="w-full rounded-xl border border-navy-800 bg-navy-950 p-3 font-mono text-xs text-slate-200 focus:outline-none focus:border-brand-500"
          />
        </Card>

        {audit && (
          <Card className="p-5 space-y-3" aria-label="OSV advisory references">
            <h2 className="text-sm font-semibold text-white">OSV advisory references</h2>
            <p className="text-xs text-slate-300" role="status">{audit.osvEvidence.status}: {audit.osvEvidence.queriedComponents} of {audit.osvEvidence.totalComponents} input components returned query results.</p>
            <p className="text-xs text-slate-400">Batch references do not provide severity, CVSS, fixed versions or proof of deployment. Partial or unavailable results are not clean scans.</p>
            {audit.osvEvidence.references.length > 0 && (
              <div className="overflow-x-auto"><table className="w-full text-left text-xs">
                <thead><tr><th scope="col">Package</th><th scope="col">Input version</th><th scope="col">Advisory ID</th></tr></thead>
                <tbody>{audit.osvEvidence.references.map(ref => (
                  <tr key={`${ref.packageName}:${ref.version}:${ref.advisoryId}`} className="border-t border-navy-800">
                    <td className="py-2 pr-3 break-all">{ref.packageName}</td><td className="py-2 pr-3">{ref.version}</td><td className="py-2 break-all">{ref.advisoryId}</td>
                  </tr>
                ))}</tbody>
              </table></div>
            )}
          </Card>
        )}

        {/* Results Tabs */}
        {audit && (
          <Card className="p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-navy-800 pb-3">
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => setActiveView("vulnerabilities")}
                  className={`px-3 py-2 rounded-lg text-xs font-semibold min-h-[44px] flex items-center gap-1.5 ${
                    activeView === "vulnerabilities"
                      ? "bg-brand-500/20 text-brand-300 border border-brand-500/40"
                      : "text-slate-400 bg-navy-950 border border-navy-800"
                  }`}
                >
                  <ShieldAlert className="w-4 h-4" />
                  <span>CVE Findings ({audit.vulnerabilities.length})</span>
                </button>
                <button
                  type="button"
                  onClick={() => setActiveView("components")}
                  className={`px-3 py-2 rounded-lg text-xs font-semibold min-h-[44px] flex items-center gap-1.5 ${
                    activeView === "components"
                      ? "bg-brand-500/20 text-brand-300 border border-brand-500/40"
                      : "text-slate-400 bg-navy-950 border border-navy-800"
                  }`}
                >
                  <PackageCheck className="w-4 h-4" />
                  <span>Input components ({audit.components.length})</span>
                </button>
              </div>

              {canOperate && reviewedPayload && activeView === "vulnerabilities" && audit.vulnerabilities.length > 0 && (
                targets.length > 0 ? (
                <div className="flex flex-wrap items-center gap-2">
                  <select
                    aria-label="Select target for backlog promotion"
                    value={selectedTargetId}
                    onChange={(e) => setSelectedTargetId(e.target.value)}
                    className="rounded-lg border border-navy-800 bg-navy-950 px-3 py-2 text-xs text-slate-200 min-h-[44px]"
                  >
                    <option value="">Select reviewed target</option>
                    {targets.map((t) => (
                      <option key={t.id} value={t.id}>
                        {t.name}
                      </option>
                    ))}
                  </select>
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={handlePromoteToBacklog}
                    disabled={isLoading || !selectedTargetId}
                    className="min-h-[44px] border-brand-500/40 text-brand-300"
                  >
                    Record reviewed manifest matches
                  </Button>
                </div>
                ) : (
                  <span className="text-[11px] text-slate-400">
                    Register a target before recording reviewed manifest matches.
                  </span>
                )
              )}

              {activeView === "components" && (
                <div className="relative w-full sm:w-64">
                  <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    type="text"
                    aria-label="Filter SBOM packages or PURL"
                    value={componentSearch}
                    onChange={(e) => setComponentSearch(e.target.value)}
                    placeholder="Filter packages or purl..."
                    className="w-full pl-9 pr-3 py-2 rounded-lg border border-navy-800 bg-navy-950 text-xs text-slate-200 min-h-[44px]"
                  />
                </div>
              )}
            </div>

            {activeView === "vulnerabilities" && audit.vulnerabilities.length === 0 && (
                <div className="p-6 text-center space-y-2">
                  <Info className="w-8 h-8 text-slate-400 mx-auto" />
                  <p className="text-sm font-semibold text-white">No offline advisory matches</p>
                  <p className="text-xs text-slate-400">
                    No matches in the bundled matrix. This does not establish security, installed versions or compliance.
                  </p>
                </div>
            )}
            {activeView === "vulnerabilities" && audit.vulnerabilities.length > 0 && (
                <div className="space-y-3">
                  {audit.vulnerabilities.map((v) => (
                    <div
                      key={v.id}
                      className="p-4 rounded-xl border border-navy-800 bg-navy-950/60 space-y-2"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-2">
                          <Badge variant={v.severity}>{v.severity}</Badge>
                          {v.cisaKev && (
                            <span className="px-2 py-0.5 rounded-full text-[10px] font-bold uppercase bg-rose-500/20 text-rose-300 border border-rose-500/40">
                              Bundled KEV reference
                            </span>
                          )}
                          <span className="font-mono text-xs text-brand-300">{v.cveId}</span>
                          <span className="text-sm font-semibold text-white">{v.title}</span>
                        </div>
                        <span className="text-xs font-mono text-slate-400">CVSS {v.cvssScore.toFixed(1)}</span>
                      </div>
                      <p className="text-xs text-slate-300">{v.description}</p>
                      <div className="flex flex-wrap items-center justify-between gap-2 pt-1 text-xs">
                        <span className="text-slate-400">
                          Input version: <code className="text-rose-300">{v.packageName}@{v.installedVersion}</code> &rarr; Fixed:{" "}
                          <code className="text-emerald-300">{v.fixedVersion}</code>
                        </span>
                        <code className="px-2 py-1 rounded bg-navy-900 border border-navy-800 text-emerald-300 font-mono break-all max-w-full">
                          {v.upgradeCommand}
                        </code>
                      </div>
                    </div>
                  ))}
                </div>
            )}
            {activeView === "components" && (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-navy-800 text-slate-400">
                      <th className="py-2 pr-3">Package</th>
                      <th className="py-2 pr-3">Version</th>
                      <th className="py-2 pr-3">Scope</th>
                      <th className="py-2 pr-3">License</th>
                      <th className="py-2">PURL</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-navy-800/60">
                    {filteredComponents.slice(0, 100).map((c) => (
                      <tr key={`${c.purl}:${Boolean(c.versionUnresolved)}`}>
                        <td className="py-2 pr-3 font-semibold text-white">{c.name}</td>
                        <td className="py-2 pr-3 font-mono text-brand-300">{c.versionUnresolved ? "Unresolved version" : c.version}</td>
                        <td className="py-2 pr-3 text-slate-300">{c.scope}</td>
                        <td className="py-2 pr-3 text-slate-400">{c.license || "—"}</td>
                        <td className="py-2 font-mono text-slate-400 truncate max-w-xs">{c.versionUnresolved ? "Not exported" : c.purl}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
        )}
      </div>
    </div>
  );
}
