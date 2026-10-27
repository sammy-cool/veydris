"use client";

import React, { useEffect, useState } from "react";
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
} from "lucide-react";
import { TopHeader } from "@/components/layout/TopHeader";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/Card";
import { Modal } from "@/components/ui/Modal";
import { TargetDto } from "@/types";
import { formatDate } from "@/lib/utils";

export default function TargetsPage() {
  const [targets, setTargets] = useState<TargetDto[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [scanningTargetId, setScanningTargetId] = useState<string | null>(null);
  const [recheckingTargetId, setRecheckingTargetId] = useState<string | null>(null);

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

  const fetchTargets = async () => {
    try {
      setIsLoading(true);
      const res = await fetch("/api/targets");
      const data = await res.json();
      setTargets(data || []);
    } catch (err) {
      console.error("Failed to load targets", err);
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    fetchTargets();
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
    } catch (err: any) {
      setAddError(err.message || "Network error registering target.");
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleQuickScan = async (targetId: string) => {
    try {
      setScanningTargetId(targetId);
      await fetch("/api/scans", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ targetId, profile: "OWASP_TOP_10", mockMode: false }),
      });
      await fetchTargets();
    } catch (err) {
      console.error("Failed to run quick scan", err);
    } finally {
      setScanningTargetId(null);
    }
  };

  const handleRecheckHealth = async (id: string) => {
    try {
      setRecheckingTargetId(id);
      const res = await fetch("/api/targets", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ id }),
      });
      if (res.ok) {
        await fetchTargets();
      }
    } catch (err) {
      console.error("Failed to re-probe target", err);
    } finally {
      setRecheckingTargetId(null);
    }
  };

  const handleConfirmDelete = async () => {
    if (!targetToDelete) return;
    try {
      setIsDeleting(true);
      const res = await fetch(`/api/targets?id=${targetToDelete.id}`, { method: "DELETE" });
      if (res.ok) {
        setTargetToDelete(null);
        await fetchTargets();
      }
    } catch (err) {
      console.error("Failed to delete target", err);
    } finally {
      setIsDeleting(false);
    }
  };

  const avgScore =
    targets.length > 0
      ? Math.round(targets.reduce((acc, t) => acc + t.securityScore, 0) / targets.length)
      : 100;

  return (
    <div className="flex flex-col min-h-screen">
      <TopHeader
        title="Monitored Targets & Attack Surfaces"
        description="Continuous asset discovery and perimeter health monitoring"
        onNewScanClick={() => setIsModalOpen(true)}
      />

      <div className="p-6 space-y-6 flex-1">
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
                <div className="text-2xl font-bold text-emerald-400 mt-1">{avgScore}/100</div>
              </div>
              <div className="w-10 h-10 rounded-lg bg-emerald-500/10 flex items-center justify-center text-emerald-400">
                <ShieldCheck className="w-5 h-5" />
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardContent className="p-5 flex items-center justify-between">
              <div>
                <span className="text-xs text-slate-400">Perimeter TLS Cipher Health</span>
                <div className="text-2xl font-bold text-blue-400 mt-1">100% Valid</div>
              </div>
              <div className="w-10 h-10 rounded-lg bg-blue-500/10 flex items-center justify-center text-blue-400">
                <Lock className="w-5 h-5" />
              </div>
            </CardContent>
          </Card>
        </div>

        {/* Action Bar */}
        <div className="flex items-center justify-between">
          <div>
            <h3 className="text-base font-semibold text-white">Target Inventory</h3>
            <p className="text-xs text-slate-400">Configured hostnames and continuous API endpoints</p>
          </div>
          <Button size="sm" variant="primary" onClick={() => setIsModalOpen(true)} className="gap-1.5">
            <Plus className="w-4 h-4" />
            <span>Add Target Domain</span>
          </Button>
        </div>

        {/* Targets Table */}
        <Card>
          <CardContent className="p-0 overflow-x-auto">
            <table className="w-full text-left text-xs text-slate-300">
              <thead className="bg-navy-950 text-slate-400 border-b border-navy-800 uppercase tracking-wider text-[10px]">
                <tr>
                  <th className="py-3 px-5">Target Name &amp; URL</th>
                  <th className="py-3 px-5">Environment</th>
                  <th className="py-3 px-5">Security Posture</th>
                  <th className="py-3 px-5">SSL / TLS</th>
                  <th className="py-3 px-5">Active Findings</th>
                  <th className="py-3 px-5">Last Audited</th>
                  <th className="py-3 px-5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-navy-800">
                {isLoading ? (
                  <tr>
                    <td colSpan={7} className="py-8 text-center text-slate-500">
                      Loading targets...
                    </td>
                  </tr>
                ) : targets.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="py-8 text-center text-slate-500">
                      No targets added yet. Click &quot;Add Target Domain&quot; to begin.
                    </td>
                  </tr>
                ) : (
                  targets.map((target) => (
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
                        <span
                          className={
                            target.securityScore >= 90
                              ? "text-emerald-400"
                              : target.securityScore >= 70
                              ? "text-amber-400"
                              : "text-red-400"
                          }
                        >
                          {target.securityScore} / 100
                        </span>
                      </td>
                      <td className="py-3.5 px-5">
                        <div className="flex items-center gap-1.5">
                          <Badge
                            variant={
                              target.sslStatus === "Valid"
                                ? "success"
                                : target.sslStatus === "Expiring"
                                ? "warning"
                                : target.sslStatus === "None"
                                ? "neutral"
                                : "danger"
                            }
                          >
                            {target.sslStatus}
                          </Badge>
                          <button
                            onClick={() => handleRecheckHealth(target.id)}
                            disabled={recheckingTargetId === target.id}
                            title="Re-probe SSL & live endpoint health"
                            className="text-slate-500 hover:text-brand-300 p-1 rounded hover:bg-navy-800 transition-colors"
                          >
                            <RefreshCw
                              className={`w-3 h-3 ${
                                recheckingTargetId === target.id ? "animate-spin text-brand-400" : ""
                              }`}
                            />
                          </button>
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
                          <button
                            onClick={() => setTargetToDelete({ id: target.id, name: target.name })}
                            className="text-slate-400 hover:text-red-400 p-1.5 rounded hover:bg-navy-800 transition-colors"
                            title="Delete Target"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </CardContent>
        </Card>
      </div>

      {/* Add Target Modal */}
      <Modal
        isOpen={isModalOpen}
        onClose={() => setIsModalOpen(false)}
        title="Add Monitored Target"
        description="Register a web domain, subdomain, or API endpoint for automated DAST testing."
      >
        <form onSubmit={handleAddTarget} className="space-y-4">
          <div className="space-y-1.5">
            <label className="text-xs font-medium text-slate-300">Target Name / Identifier</label>
            <input
              type="text"
              required
              value={targetName}
              onChange={(e) => setTargetName(e.target.value)}
              placeholder="e.g. Production Billing API"
              className="w-full h-10 px-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-brand-500"
            />
          </div>

          <div className="space-y-1.5">
            <label className="text-xs font-medium text-slate-300">Target URL</label>
            <input
              type="text"
              required
              value={targetUrl}
              onChange={(e) => setTargetUrl(e.target.value)}
              placeholder="https://api.yourdomain.com"
              className="w-full h-10 px-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-brand-500"
            />
          </div>

          <div className="p-2.5 rounded-lg bg-navy-950/80 border border-navy-800 text-[11px] text-slate-400 flex items-center gap-2">
            <Lock className="w-3.5 h-3.5 text-brand-400 flex-shrink-0" />
            <span>SSL certificate validity, expiration, and reachability are automatically probed live over the network upon registration.</span>
          </div>

          <div className="space-y-1.5">
            <label className="text-xs font-medium text-slate-300">Environment</label>
            <select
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
            <div className="p-3 rounded-lg bg-red-950/40 border border-red-500/30 text-xs text-red-300 flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-red-400 shrink-0" />
              <span>{addError}</span>
            </div>
          )}

          <div className="pt-2 flex items-center justify-end gap-2">
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={() => setIsModalOpen(false)}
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
        onClose={() => setTargetToDelete(null)}
        title="Delete Monitored Target"
        description="Permanently remove target and purge all associated scan logs and findings."
      >
        <div className="space-y-4">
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
              onClick={() => setTargetToDelete(null)}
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
    </div>
  );
}
