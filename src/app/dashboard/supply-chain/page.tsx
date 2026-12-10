"use client";

import React, { useState, useEffect, useCallback } from "react";
import { TopHeader } from "@/components/layout/TopHeader";
import { Card } from "@/components/ui/Card";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { useCurrentUser } from "@/hooks/useCurrentUser";
import { isOperatorOrAdmin } from "@/config/rbac";
import {
  PackageCheck,
  Download,
  RefreshCw,
  ShieldAlert,
  CheckCircle2,
  Search,
  Upload,
} from "lucide-react";

interface SbomComponentDto {
  name: string;
  version: string;
  purl: string;
  scope: "required" | "optional";
  license?: string;
  direct: boolean;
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
    owaspA06Status: "PASS" | "WARN" | "FAIL";
    osvLiveQueried: boolean;
  };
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

const SAMPLE_MANIFESTS: Record<Ecosystem, string> = {
  npm: JSON.stringify(
    {
      name: "sample-vulnerable-service",
      version: "1.2.0",
      dependencies: {
        lodash: "4.17.19",
        minimist: "1.2.5",
        axios: "1.4.0",
        next: "15.1.0",
      },
    },
    null,
    2
  ),
  pypi: `urllib3==1.26.15\ncryptography==39.0.0\nPyYAML==5.3.1\nrequests==2.28.2\n`,
  go: `module github.com/acme/edge-gateway\n\ngo 1.21\n\nrequire (\n\tgolang.org/x/net v0.15.0\n\tgolang.org/x/crypto v0.14.0\n\tgithub.com/gin-gonic/gin v1.9.0\n)\n`,
};

function getA06BadgeVariant(status: "PASS" | "WARN" | "FAIL") {
  if (status === "PASS") return "LOW" as const;
  if (status === "WARN") return "MEDIUM" as const;
  return "CRITICAL" as const;
}

export default function SupplyChainPage() {
  const sessionUser = useCurrentUser();
  const canOperate = isOperatorOrAdmin(sessionUser.role);
  const [audit, setAudit] = useState<SupplyChainResponse | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [liveOsv, setLiveOsv] = useState(false);
  const [ecosystem, setEcosystem] = useState<Ecosystem>("npm");
  const [manifestInput, setManifestInput] = useState(SAMPLE_MANIFESTS.npm);
  const [componentSearch, setComponentSearch] = useState("");
  const [activeView, setActiveView] = useState<"vulnerabilities" | "components">("vulnerabilities");
  const [targets, setTargets] = useState<Array<{ id: string; name: string }>>([]);
  const [selectedTargetId, setSelectedTargetId] = useState("");
  const [promotionMsg, setPromotionMsg] = useState<string | null>(null);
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
        if (Array.isArray(list)) {
          setTargets(list);
          if (list.length > 0) setSelectedTargetId(list[0].id);
        }
      })
      .catch((err) => {
        if (err instanceof Error && err.name === "AbortError") return;
        setError(err instanceof Error ? err.message : "Failed to load monitored targets.");
      });
    return () => controller.abort();
  }, []);

  const loadWorkspaceAudit = useCallback(async (signal?: AbortSignal) => {
    setIsLoading(true);
    setError(null);
    try {
      const res = await fetch(`/api/supply-chain?liveOsv=${liveOsv ? "true" : "false"}`, { signal });
      if (res.status === 401) {
        window.location.assign("/login");
        return;
      }
      const data = await res.json().catch(() => null);
      if (!res.ok) throw new Error(data?.error || `Failed to load supply chain audit (HTTP ${res.status}).`);
      setAuditSource("workspace");
      setAudit(data);
    } catch (err: unknown) {
      if (err instanceof Error && err.name === "AbortError") return;
      setError(err instanceof Error ? err.message : "Failed to load audit");
    } finally {
      if (!signal?.aborted) setIsLoading(false);
    }
  }, [liveOsv]);

  useEffect(() => {
    const controller = new AbortController();
    loadWorkspaceAudit(controller.signal);
    return () => controller.abort();
  }, [loadWorkspaceAudit]);

  const buildAuditPayload = () => {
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
  };

  const handleCustomManifestAudit = async () => {
    setIsLoading(true);
    setError(null);
    setPromotionMsg(null);
    try {
      const res = await fetch("/api/supply-chain", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(buildAuditPayload()),
      });
      const data = await res.json().catch(() => null);
      if (!res.ok) throw new Error(data?.error || "Custom manifest audit failed");
      setAuditSource("custom");
      setAudit(data);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Invalid manifest input");
    } finally {
      setIsLoading(false);
    }
  };

  const handlePromoteToBacklog = async () => {
    if (!selectedTargetId || !audit) return;
    setIsLoading(true);
    setError(null);
    setPromotionMsg(null);
    try {
      const res = await fetch("/api/supply-chain", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ...buildAuditPayload(),
          targetId: selectedTargetId,
          promoteToBacklog: true,
        }),
      });
      const data = await res.json().catch(() => null);
      if (!res.ok) throw new Error(data?.error || `Failed to promote CVEs to backlog (HTTP ${res.status}).`);
      setAudit(data);
      const p = data.promotion;
      if (p) {
        setPromotionMsg(
          `Promoted ${p.promotedCount} OWASP A06 CVEs to target backlog (${p.skippedCount} already tracked).`
        );
      }
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Promotion failed");
    } finally {
      setIsLoading(false);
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
      <TopHeader
        title="SBOM & Supply Chain Security (OWASP A06)"
        description="CycloneDX v1.5 Software Bill of Materials & CVE dependency auditing"
        glossaryKey="sbom"
      />

      <div className="p-4 sm:p-6 lg:p-8 max-w-7xl mx-auto space-y-6">
        {/* Controls */}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-3">
            <Button
              onClick={() => loadWorkspaceAudit()}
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
                onChange={(e) => setLiveOsv(e.target.checked)}
                className="rounded border-navy-700 bg-navy-900 text-brand-500"
              />
              <span>Live OSV.dev Lookup</span>
            </label>
          </div>

          <Button
            variant="outline"
            onClick={handleDownloadCycloneDx}
            disabled={!audit}
            className="gap-2 min-h-[44px] border-navy-700"
          >
            <Download className="w-4 h-4" />
            <span>Export CycloneDX v1.5 SBOM</span>
          </Button>
        </div>

        {!canOperate && sessionUser.loaded && (
          <div className="p-3 rounded-xl border border-amber-500/30 bg-amber-500/10 text-xs text-amber-200">
            Read-only <span className="font-mono font-semibold">{sessionUser.role}</span> access: workspace SBOM inspection and CycloneDX exports remain available; custom manifest scans and backlog promotion require OPERATOR or ADMIN role.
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
        {audit && (
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <Card className="p-4 space-y-1">
              <div className="flex items-center justify-between gap-2">
                <p className="text-xs text-slate-400">Total SBOM Components</p>
                <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-navy-900 border border-navy-800 text-brand-300">
                  {auditSource === "custom" ? "Custom Manifest" : "Workspace"}
                </span>
              </div>
              <p className="text-2xl font-bold text-white">{audit.summary.totalComponents}</p>
              <p className="text-[11px] text-slate-400 font-mono truncate">{audit.projectName}@{audit.projectVersion}</p>
            </Card>
            <Card className="p-4 space-y-1">
              <p className="text-xs text-slate-400">Vulnerable Packages</p>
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
              <p className="text-xs text-slate-400">OWASP A06 Posture</p>
              <div className="pt-1">
                <Badge variant={getA06BadgeVariant(audit.summary.owaspA06Status)}>
                  {audit.summary.owaspA06Status}
                </Badge>
              </div>
              <p className="text-[11px] text-slate-400">
                {audit.summary.osvLiveQueried ? "OSV.dev + Offline Matrix" : "Offline CVE Matrix"}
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
                Paste package.json, requirements.txt, or go.mod to detect vulnerable dependencies and export CycloneDX v1.5 SBOMs.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <select
                aria-label="Select dependency ecosystem"
                value={ecosystem}
                onChange={(e) => {
                  const nextEco = e.target.value as Ecosystem;
                  setEcosystem(nextEco);
                  const isUnmodifiedSample = Object.values(SAMPLE_MANIFESTS).some(
                    (sample) => sample.trim() === manifestInput.trim()
                  );
                  if (!manifestInput.trim() || isUnmodifiedSample) {
                    setManifestInput(SAMPLE_MANIFESTS[nextEco]);
                  }
                }}
                className="rounded-lg border border-navy-800 bg-navy-950 px-3 py-2 text-xs text-slate-200 min-h-[44px]"
              >
                <option value="npm">Node.js (package.json)</option>
                <option value="pypi">Python (requirements.txt)</option>
                <option value="go">Go (go.mod)</option>
              </select>
              <Button
                onClick={handleCustomManifestAudit}
                disabled={!canOperate || isLoading}
                title={!canOperate ? "OPERATOR or ADMIN role required to run custom manifest audits" : undefined}
                size="sm"
                className="min-h-[44px]"
              >
                Run Manifest Audit
              </Button>
            </div>
          </div>
          <textarea
            value={manifestInput}
            onChange={(e) => setManifestInput(e.target.value)}
            rows={6}
            aria-label={`Custom ${MANIFEST_FILENAME_BY_ECOSYSTEM[ecosystem]} manifest`}
            className="w-full rounded-xl border border-navy-800 bg-navy-950 p-3 font-mono text-xs text-slate-200 focus:outline-none focus:border-brand-500"
          />
        </Card>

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
                  <span>SBOM Components ({audit.components.length})</span>
                </button>
              </div>

              {canOperate && activeView === "vulnerabilities" && audit.vulnerabilities.length > 0 && (
                targets.length > 0 ? (
                <div className="flex flex-wrap items-center gap-2">
                  <select
                    aria-label="Select target for backlog promotion"
                    value={selectedTargetId}
                    onChange={(e) => setSelectedTargetId(e.target.value)}
                    className="rounded-lg border border-navy-800 bg-navy-950 px-3 py-2 text-xs text-slate-200 min-h-[44px]"
                  >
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
                    disabled={isLoading}
                    className="min-h-[44px] border-brand-500/40 text-brand-300"
                  >
                    Promote CVEs to Backlog
                  </Button>
                </div>
                ) : (
                  <span className="text-[11px] text-slate-400">
                    Add a monitored target in Targets to promote CVEs to your backlog.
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
                  <CheckCircle2 className="w-8 h-8 text-emerald-400 mx-auto" />
                  <p className="text-sm font-semibold text-white">Zero Known Supply Chain CVEs Detected</p>
                  <p className="text-xs text-slate-400">
                    All {audit.components.length} inspected components passed OWASP A06 checks.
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
                              CISA KEV Exploited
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
                          Installed: <code className="text-rose-300">{v.packageName}@{v.installedVersion}</code> &rarr; Fixed:{" "}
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
                      <tr key={c.purl}>
                        <td className="py-2 pr-3 font-semibold text-white">{c.name}</td>
                        <td className="py-2 pr-3 font-mono text-brand-300">{c.version}</td>
                        <td className="py-2 pr-3 text-slate-300">{c.scope}</td>
                        <td className="py-2 pr-3 text-slate-400">{c.license || "—"}</td>
                        <td className="py-2 font-mono text-slate-400 truncate max-w-xs">{c.purl}</td>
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
