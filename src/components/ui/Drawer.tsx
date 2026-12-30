"use client";

import React, { useEffect, useRef, useState } from "react";
import { useDialogLifecycle } from "@/hooks/useDialogLifecycle";
import { X, ShieldAlert, CheckCircle2, Copy, Check, Terminal, Download, Code2, Trash2, Sparkles } from "lucide-react";
import { Badge } from "./Badge";
import { Button } from "./Button";
import { VulnerabilityDto, VulnerabilityStatus } from "@/types";
import { BRAND } from "@/config/brand";
import { generateRemediationPatches } from "@/lib/remediation/patchGenerator";
import { copyTextToClipboard } from "@/lib/utils";

type FrameworkKey = "nextjs" | "nginx" | "apache" | "express";

const FRAMEWORK_TABS: ReadonlyArray<{ key: FrameworkKey; label: string }> = [
  { key: "nextjs", label: "Next.js / Node" },
  { key: "nginx", label: "NGINX (conf)" },
  { key: "apache", label: "Apache (.htaccess)" },
  { key: "express", label: "Express.js (Helmet)" },
];

interface DrawerProps {
  isOpen: boolean;
  onClose: () => void;
  vulnerability: VulnerabilityDto | null;
  onStatusChange?: (vulnId: string, newStatus: VulnerabilityStatus) => void;
  onDelete?: (vulnId: string) => void;
  onOpenRemediationStudio?: (vuln: VulnerabilityDto) => void;
}

export function VulnerabilityDrawer({ isOpen, vulnerability, ...actions }: DrawerProps) {
  if (!isOpen || !vulnerability) return null;
  return <VulnerabilityDetails key={vulnerability.id} vulnerability={vulnerability} {...actions} />;
}

function VulnerabilityDetails({ onClose, vulnerability, onStatusChange, onDelete, onOpenRemediationStudio }: Omit<DrawerProps, "isOpen" | "vulnerability"> & { vulnerability: VulnerabilityDto }) {
  const [copied, setCopied] = useState(false);
  const [selectedFramework, setSelectedFramework] = useState<FrameworkKey>("nextjs");
  const [copiedFramework, setCopiedFramework] = useState<FrameworkKey | null>(null);
  const copiedTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const patchTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const mounted = useRef(false);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
      if (copiedTimerRef.current) clearTimeout(copiedTimerRef.current);
      if (patchTimerRef.current) clearTimeout(patchTimerRef.current);
    };
  }, []);
  const drawerRef = useRef<HTMLDivElement>(null);
  useDialogLifecycle(true, onClose, drawerRef);

  const handleCopy = async (text: string) => {
    const ok = await copyTextToClipboard(text);
    if (!ok || !mounted.current) return;
    setCopied(true);
    if (copiedTimerRef.current) clearTimeout(copiedTimerRef.current);
    copiedTimerRef.current = setTimeout(() => setCopied(false), 2000);
  };

  const handleExportAdvisory = () => {
    const mdContent = `# Security Advisory: ${vulnerability.title}

- **Advisory ID**: VEYDRIS-${vulnerability.id.slice(0, 8).toUpperCase()}
- **Date**: ${new Date(vulnerability.detectedAt).toUTCString()}
- **Severity**: ${vulnerability.severity}
- **CVSS Score**: ${vulnerability.cvssScore.toFixed(1)}
- **CWE**: ${vulnerability.cweId || "N/A"}
- **CVE**: ${vulnerability.cveId || "N/A"}
- **Recorded triage status**: ${vulnerability.status}
- **Remediation verification**: Not verified

## Affected Endpoint
- **URL**: ${vulnerability.affectedUrl}
- **Method**: ${vulnerability.httpMethod}
${vulnerability.parameter ? `- **Parameter**: ${vulnerability.parameter}\n` : ""}
## Vulnerability Impact & Analysis
${vulnerability.description}

## Proof of Concept / Raw HTTP Evidence
\`\`\`http
${vulnerability.proofOfConcept || "No raw payload recorded"}
\`\`\`

## Recommended Remediation
${vulnerability.remediation || "Apply standard secure coding practices and patch dependencies."}

---
*Exported from ${BRAND.name} stored records. Source and remediation are not independently verified.*
`;

    const blob = new Blob([mdContent], { type: "text/markdown;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.setAttribute("href", url);
    link.setAttribute("download", `veydris-advisory-${vulnerability.id.slice(0, 8)}.md`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  return (
    <div className="fixed inset-0 z-50 overflow-hidden">
      {/* Backdrop */}
      <div
        className="absolute inset-0 bg-navy-950/80 backdrop-blur-sm transition-opacity"
        onClick={onClose}
      />

      <div className="fixed inset-y-0 right-0 left-0 sm:left-auto w-full sm:w-auto max-w-full flex justify-end pl-0 sm:pl-10">
        <div
          ref={drawerRef}
          tabIndex={-1}
          role="dialog"
          aria-modal="true"
          aria-label={vulnerability.title}
          className="w-full max-w-2xl bg-navy-900 border-l border-navy-800 shadow-2xl flex flex-col"
        >
          {/* Header */}
          <div className="p-4 sm:p-6 border-b border-navy-800 flex items-start justify-between gap-3 bg-navy-950/40">
            <div className="space-y-2 min-w-0 flex-1">
              <div className="flex items-center gap-2 flex-wrap">
                <Badge variant={vulnerability.severity}>{vulnerability.severity}</Badge>
                <span className="text-xs font-mono px-2 py-0.5 rounded bg-navy-800 text-slate-300 border border-navy-700">
                  CVSS {vulnerability.cvssScore.toFixed(1)}
                </span>
                {vulnerability.cweId && (
                  <span className="text-xs font-mono text-slate-400">
                    {vulnerability.cweId}
                  </span>
                )}
                {vulnerability.cveId && (
                  <span className="text-xs font-mono text-brand-400 bg-brand-500/10 px-2 py-0.5 rounded border border-brand-500/20">
                    {vulnerability.cveId}
                  </span>
                )}
              </div>
              <h2 className="text-base sm:text-lg font-semibold text-white leading-snug break-words">
                {vulnerability.title}
              </h2>
            </div>
            <div className="flex items-center gap-1.5 sm:gap-2 shrink-0">
              <Button
                size="sm"
                variant="outline"
                onClick={handleExportAdvisory}
                className="text-xs px-2.5 text-slate-300 hover:text-white"
                title="Export Markdown Security Advisory"
              >
                <Download className="w-3.5 h-3.5 mr-1 text-brand-400" />
                Export .md
              </Button>
              <button
                type="button"
                onClick={onClose}
                aria-label="Close vulnerability details drawer"
                className="text-slate-400 hover:text-white min-h-[44px] min-w-[44px] flex items-center justify-center rounded-lg hover:bg-navy-800 transition-colors shrink-0"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
          </div>

          {/* Drawer Body */}
          <div data-dialog-body className="flex-1 overflow-y-auto p-4 sm:p-6 space-y-6">
            {/* Target Location Card */}
            <div className="bg-navy-850 p-4 rounded-lg border border-navy-800 space-y-2">
              <span className="text-xs font-medium text-slate-400 uppercase tracking-wider">
                Vulnerable Endpoint
              </span>
              <div className="flex items-center gap-2 text-sm font-mono text-slate-200 break-all bg-navy-900 p-2.5 rounded border border-navy-800">
                <span className="px-1.5 py-0.5 rounded text-xs font-bold bg-brand-600/20 text-brand-400 border border-brand-500/30">
                  {vulnerability.httpMethod}
                </span>
                <span>{vulnerability.affectedUrl}</span>
              </div>
              {vulnerability.parameter && (
                <div className="text-xs text-slate-400">
                  Vulnerable Parameter:{" "}
                  <code className="text-amber-400 bg-navy-900 px-1 py-0.5 rounded">
                    {vulnerability.parameter}
                  </code>
                </div>
              )}
            </div>

            {/* Description & Impact */}
            <div className="space-y-2">
              <h4 className="text-xs font-semibold text-slate-300 uppercase tracking-wider flex items-center gap-2">
                <ShieldAlert className="w-4 h-4 text-brand-400" />
                Vulnerability Impact & Analysis
              </h4>
              <p className="text-sm text-slate-300 leading-relaxed bg-navy-850 p-4 rounded-lg border border-navy-800">
                {vulnerability.description}
              </p>
            </div>

            {/* Proof of Concept Evidence */}
            {vulnerability.proofOfConcept && (
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <h4 className="text-xs font-semibold text-slate-300 uppercase tracking-wider flex items-center gap-2">
                    <Terminal className="w-4 h-4 text-amber-400" />
                    Proof of Concept / Raw HTTP Evidence
                  </h4>
                  <button
                    type="button"
                    onClick={() => handleCopy(vulnerability.proofOfConcept!)}
                    className="text-xs flex items-center gap-1 text-slate-400 hover:text-white min-h-[44px] sm:min-h-0 px-2 rounded"
                  >
                    {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                    {copied ? "Copied" : "Copy PoC"}
                  </button>
                </div>
                <pre className="text-xs font-mono bg-navy-950 p-4 rounded-lg border border-navy-800 text-slate-300 overflow-x-auto whitespace-pre-wrap leading-normal">
                  {vulnerability.proofOfConcept}
                </pre>
              </div>
            )}

            {/* Remediation Guide & Patch */}
            {vulnerability.remediation && (
              <div className="space-y-2">
                <h4 className="text-xs font-semibold text-emerald-400 uppercase tracking-wider flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4" />
                  Recommended Remediation
                </h4>
                <div className="bg-emerald-950/20 border border-emerald-500/20 rounded-lg p-4 space-y-2">
                  <p className="text-sm text-emerald-200/90 leading-relaxed">
                    {vulnerability.remediation}
                  </p>
                </div>
              </div>
            )}

            {/* Automated Remediation Patch Generator (Framework Diffs) */}
            {(() => {
              const patches = generateRemediationPatches(vulnerability.title, vulnerability.cweId);
              const copiedPatch = copiedFramework === selectedFramework;
              return (
                <div className="space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h4 className="text-xs font-semibold text-brand-300 uppercase tracking-wider flex items-center gap-2">
                      <Code2 className="w-4 h-4 text-brand-400" />
                      One-Click Framework Patch Diffs
                    </h4>
                    <button
                      type="button"
                      onClick={async () => {
                        const ok = await copyTextToClipboard(patches[selectedFramework]);
                        if (!ok || !mounted.current) return;
                        setCopiedFramework(selectedFramework);
                        if (patchTimerRef.current) clearTimeout(patchTimerRef.current);
                        patchTimerRef.current = setTimeout(() => setCopiedFramework(null), 2000);
                      }}
                      className="min-h-[44px] text-xs flex items-center gap-1.5 px-3 py-1.5 rounded bg-navy-800 text-slate-300 hover:text-white hover:bg-navy-700 transition-colors"
                    >
                      {copiedPatch ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                      <span>{copiedPatch ? "Copied Patch!" : "Copy Drop-In Patch"}</span>
                    </button>
                  </div>

                  <div className="rounded-lg border border-navy-800 bg-navy-950 overflow-hidden shadow-lg">
                    {/* Framework Selector Tabs */}
                    <div
                      role="tablist"
                      aria-label="Patch framework"
                      className="flex items-center border-b border-navy-800 bg-navy-900/90 px-2 pt-2 gap-1 overflow-x-auto"
                    >
                      {FRAMEWORK_TABS.map((tab) => (
                        <button
                          key={tab.key}
                          type="button"
                          role="tab"
                          aria-selected={selectedFramework === tab.key}
                          onClick={() => setSelectedFramework(tab.key)}
                          className={`min-h-[44px] px-3 py-1.5 text-xs font-medium rounded-t transition-colors whitespace-nowrap ${
                            selectedFramework === tab.key
                              ? "bg-navy-950 text-white border-t-2 border-brand-500 font-semibold shadow"
                              : "text-slate-400 hover:text-slate-200"
                          }`}
                        >
                          {tab.label}
                        </button>
                      ))}
                    </div>

                    <pre className="p-4 text-xs font-mono text-emerald-300/95 overflow-x-auto whitespace-pre leading-relaxed max-h-60">
                      {patches[selectedFramework]}
                    </pre>
                  </div>
                </div>
              );
            })()}

            <div className="rounded-lg border border-navy-800 p-4 text-sm text-slate-300 space-y-2">
              <h4 className="font-semibold text-white">Remediation evidence: not verified</h4>
              <p>Automatic verification is paused. Record a triage decision only after reviewing the relevant revision, deployment scope and regression evidence. Recorded resolution is not a verified fix.</p>
            </div>
          </div>

          {/* Drawer Footer / Triage Actions */}
          <div className="p-4 border-t border-navy-800 bg-navy-950/60 flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <span className="text-xs text-slate-400">Current Status:</span>
              <Badge variant={vulnerability.status}>{vulnerability.status}</Badge>
            </div>
            <div className="flex items-center gap-2 flex-wrap">
              {onOpenRemediationStudio && (
                <Button
                  size="sm"
                  variant="primary"
                  onClick={() => {
                    onClose();
                    onOpenRemediationStudio(vulnerability);
                  }}
                  className="bg-brand-600 hover:bg-brand-500 gap-1.5"
                >
                  <Sparkles className="w-3.5 h-3.5" />
                  <span>Remediation Studio</span>
                </Button>
              )}
              {onStatusChange && vulnerability.status !== "OPEN" && (
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => onStatusChange(vulnerability.id, "OPEN")}
                >
                  Reopen Issue
                </Button>
              )}
              {onStatusChange && vulnerability.status !== "RESOLVED" && (
                <Button
                  size="sm"
                  variant="primary"
                  onClick={() => onStatusChange(vulnerability.id, "RESOLVED")}
                >
                  <CheckCircle2 className="w-4 h-4 mr-1.5" />
                  Record Resolution
                </Button>
              )}
              {onStatusChange && vulnerability.status === "OPEN" && (
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => onStatusChange(vulnerability.id, "IN_REVIEW")}
                >
                  Move to In Review
                </Button>
              )}
              {onStatusChange && vulnerability.status !== "FALSE_POSITIVE" && (
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() => onStatusChange(vulnerability.id, "FALSE_POSITIVE")}
                >
                  False Positive
                </Button>
              )}
              {onDelete && (
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() => onDelete(vulnerability.id)}
                  className="text-red-400 hover:text-red-300 hover:bg-red-500/10"
                  title="Permanently remove vulnerability record"
                >
                  <Trash2 className="w-3.5 h-3.5 mr-1" />
                  Delete
                </Button>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
