"use client";

import React, { useState, useEffect, useRef } from "react";
import { useDialogLifecycle } from "@/hooks/useDialogLifecycle";
import { useCurrentUser } from "@/hooks/useCurrentUser";
import { isOperatorOrAdmin } from "@/config/rbac";
import { copyTextToClipboard } from "@/lib/utils";
import {
  X,
  GitPullRequest,
  FileCode,
  ShieldCheck,
  Copy,
  Check,
  ExternalLink,
  Sparkles,
  Shield,
  Download,
} from "lucide-react";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { VulnerabilityDto } from "@/types";
import { createPrRequest } from "./createPrRequest";

interface RemediationStudioModalProps {
  isOpen: boolean;
  onClose: () => void;
  vulnerability: VulnerabilityDto | null;
}

interface DiffLine {
  type: "removed" | "added" | "neutral";
  text: string;
  lineNum: number;
}

function generateDiffLines(vuln: VulnerabilityDto): DiffLine[] {
  const cwe = vuln.cweId || "CWE-SECURITY";
  const title = vuln.title.toLowerCase();

  if (title.includes("sql") || cwe.includes("CWE-89")) {
    return [
      { type: "neutral", text: "// Database query handler", lineNum: 1 },
      { type: "removed", text: `- const query = "SELECT * FROM users WHERE id = '" + req.query.id + "';";`, lineNum: 2 },
      { type: "removed", text: `- const user = await db.query(query);`, lineNum: 3 },
      { type: "added", text: `+ // Parameterized query to eliminate SQL injection (CWE-89)`, lineNum: 2 },
      { type: "added", text: `+ const user = await db.query("SELECT * FROM users WHERE id = $1", [req.query.id]);`, lineNum: 3 },
      { type: "neutral", text: "return res.json(user);", lineNum: 4 },
    ];
  }

  if (title.includes("xss") || cwe.includes("CWE-79")) {
    return [
      { type: "neutral", text: "// React / Next.js component render", lineNum: 1 },
      { type: "removed", text: `- <div dangerouslySetInnerHTML={{ __html: userInput }} />`, lineNum: 2 },
      { type: "added", text: `+ import DOMPurify from "isomorphic-dompurify";`, lineNum: 2 },
      { type: "added", text: `+ <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(userInput) }} />`, lineNum: 3 },
      { type: "neutral", text: "return <section>{content}</section>;", lineNum: 4 },
    ];
  }

  if (title.includes("hsts") || title.includes("header") || cwe.includes("CWE-693")) {
    return [
      { type: "neutral", text: "// Next.js security headers in next.config.mjs", lineNum: 1 },
      { type: "removed", text: `- headers: []`, lineNum: 2 },
      { type: "added", text: `+ headers: [`, lineNum: 2 },
      { type: "added", text: `+   { key: "Strict-Transport-Security", value: "max-age=63072000; includeSubDomains; preload" },`, lineNum: 3 },
      { type: "added", text: `+   { key: "X-Content-Type-Options", value: "nosniff" },`, lineNum: 4 },
      { type: "added", text: `+   { key: "X-Frame-Options", value: "DENY" }`, lineNum: 5 },
      { type: "added", text: `+ ]`, lineNum: 6 },
    ];
  }

  return [
    { type: "neutral", text: `// Target file: ${vuln.affectedUrl}`, lineNum: 1 },
    { type: "removed", text: `- // Vulnerable unvalidated input handler: ${vuln.title}`, lineNum: 2 },
    { type: "removed", text: `- processInput(req.body);`, lineNum: 3 },
    { type: "added", text: `+ // Strict schema validation & sanitization (${cwe})`, lineNum: 2 },
    { type: "added", text: `+ const validated = schema.parse(req.body);`, lineNum: 3 },
    { type: "added", text: `+ processInput(validated);`, lineNum: 4 },
    { type: "neutral", text: "return res.status(200).json({ ok: true });", lineNum: 5 },
  ];
}

type WafPlatform = "nginx" | "modsecurity" | "cloudflare";

const WAF_PLATFORM_LABELS: Record<WafPlatform, string> = {
  nginx: "Nginx",
  modsecurity: "ModSecurity (CRS)",
  cloudflare: "Cloudflare WAF",
};

function getPrResultMessage(isSuccess: boolean, isDryRun: boolean): string {
  if (!isSuccess) return "Repository operation not confirmed";
  if (isDryRun) return "Pull request plan prepared. No repository changes were made.";
  return "Draft pull request created";
}

export function RemediationStudioModal({
  isOpen,
  onClose,
  vulnerability,
}: RemediationStudioModalProps) {
  const sessionUser = useCurrentUser();
  const canOperate = isOperatorOrAdmin(sessionUser.role);
  const [repo, setRepo] = useState("");
  const [targetFilePath, setTargetFilePath] = useState("");
  const [replacementContent, setReplacementContent] = useState("");
  const [githubToken, setGithubToken] = useState("");
  const [isDryRun, setIsDryRun] = useState(true);
  const [expectedBaseSha, setExpectedBaseSha] = useState("");
  const [expectedFileSha, setExpectedFileSha] = useState("");
  const [isSubmittingPr, setIsSubmittingPr] = useState(false);
  const [prResult, setPrResult] = useState<{
    success: boolean;
    mode?: "DRY_RUN" | "LIVE_PR";
    prUrl?: string;
    branchName?: string;
    commitMessage?: string;
    stage?: string;
    replacementSha256?: string;
    instructions?: string;
    error?: string;
  } | null>(null);

  const [copiedPatch, setCopiedPatch] = useState(false);
  const [studioTab, setStudioTab] = useState<"code" | "waf">("code");
  const [wafPlatform, setWafPlatform] = useState<WafPlatform>("nginx");
  const [wafBundle, setWafBundle] = useState<{
    ruleCategory: string;
    ruleId: number;
    nginx: string;
    modsecurity: string;
    cloudflare: string;
  } | null>(null);
  const [wafError, setWafError] = useState<string | null>(null);
  const [isLoadingWaf, setIsLoadingWaf] = useState(false);
  const [copiedWafPlatform, setCopiedWafPlatform] = useState<WafPlatform | null>(null);
  const wafCopyAttempt = useRef(0);
  const operationGeneration = useRef(0);
  const patchTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const wafTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    setRepo("");
    setTargetFilePath("");
    setReplacementContent("");
    setExpectedBaseSha("");
    setExpectedFileSha("");
    setGithubToken("");
  }, [vulnerability?.id]);

  useEffect(() => {
    setIsSubmittingPr(false);
    setPrResult(null);
    setIsDryRun(true);
    setIsLoadingWaf(false);
    setWafBundle(null);
    setWafError(null);
    setStudioTab("code");
    setWafPlatform("nginx");
    setCopiedPatch(false);
    setCopiedWafPlatform(null);
    if (!isOpen) setGithubToken("");

    return () => {
      operationGeneration.current += 1;
      if (patchTimerRef.current) clearTimeout(patchTimerRef.current);
      if (wafTimerRef.current) clearTimeout(wafTimerRef.current);
    };
  }, [isOpen, vulnerability?.id]);

  const dialogRef = useRef<HTMLDivElement>(null);
  useDialogLifecycle(isOpen && Boolean(vulnerability), onClose, dialogRef);

  if (!isOpen || !vulnerability) return null;

  const diffLines = generateDiffLines(vulnerability);

  const handleCopyUnifiedDiff = async () => {
    const generation = operationGeneration.current;
    const patchText = diffLines.map((l) => l.text).join("\n");
    const ok = await copyTextToClipboard(patchText);
    if (!ok || generation !== operationGeneration.current) return;
    setCopiedPatch(true);
    if (patchTimerRef.current) clearTimeout(patchTimerRef.current);
    patchTimerRef.current = setTimeout(() => setCopiedPatch(false), 2000);
  };

  const handleDispatchPr = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canOperate) return;
    if (isSubmittingPr) return;
    const generation = operationGeneration.current;
    setIsSubmittingPr(true);
    setPrResult(null);
    try {
      const request = createPrRequest({
        repo,
        filePath: targetFilePath,
        remediatedContent: replacementContent,
        githubToken,
        dryRun: isDryRun,
        expectedBaseSha,
        expectedFileSha,
        vulnerability,
      });
      const res = await fetch("/api/remediation/github-pr", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(request),
      });

      const data = await res.json().catch(() => null);
      if (!data || typeof data.success !== "boolean") throw new Error("No confirmed response. Inspect GitHub before retrying a live operation.");
      if (generation !== operationGeneration.current) return;
      setPrResult({
        ...data,
        success: res.ok && data.success,
        mode: data.mode === "LIVE" ? "LIVE_PR" : "DRY_RUN",
      });
    } catch (err: unknown) {
      if (generation !== operationGeneration.current) return;
      setPrResult({
        success: false,
        error: err instanceof Error ? err.message : "Failed to dispatch Pull Request",
      });
    } finally {
      if (generation === operationGeneration.current) {
        setGithubToken("");
        setIsDryRun(true);
        setIsSubmittingPr(false);
      }
    }
  };

  const handleSelectWafTab = async () => {
    setStudioTab("waf");
    if (!canOperate || wafBundle || isLoadingWaf) return;
    const generation = operationGeneration.current;
    setIsLoadingWaf(true);
    setWafError(null);
    try {
      const res = await fetch("/api/remediation/waf", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          format: "all",
          vulnerability: {
            id: vulnerability.id,
            title: vulnerability.title,
            severity: vulnerability.severity,
            cweId: vulnerability.cweId,
            affectedUrl: vulnerability.affectedUrl,
            description: vulnerability.description,
          },
        }),
      });
      const data = await res.json().catch(() => null);
      if (generation !== operationGeneration.current) return;
      if (res.ok && data?.bundle) {
        setWafBundle(data.bundle);
      } else {
        setWafError(data?.error || `Failed to generate WAF rule (HTTP ${res.status})`);
      }
    } catch (err: unknown) {
      if (generation === operationGeneration.current) {
        setWafError(err instanceof Error ? err.message : "Failed to connect to WAF generator.");
      }
    } finally {
      if (generation === operationGeneration.current) setIsLoadingWaf(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-navy-950/80 backdrop-blur-sm animate-in fade-in"
      onClick={onClose}
    >
      <div
        ref={dialogRef}
        data-dialog-surface
        tabIndex={-1}
        role="dialog"
        aria-modal="true"
        aria-label="Interactive Remediation Studio"
        onClick={(e) => e.stopPropagation()}
        className="w-full max-w-4xl bg-navy-900 border border-brand-500/30 rounded-2xl shadow-2xl flex flex-col max-h-[90vh] overflow-hidden"
      >
        {/* Header */}
        <div className="p-4 sm:p-5 border-b border-navy-800 flex items-start justify-between gap-3 bg-navy-950/50">
          <div className="space-y-1 min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <Sparkles className="w-4 h-4 text-brand-400 shrink-0" />
              <h2 className="text-sm sm:text-base font-bold text-white">
                Interactive Remediation Studio
              </h2>
              <Badge variant={vulnerability.severity}>{vulnerability.severity}</Badge>
            </div>
            <p className="text-xs text-slate-400 break-words">
              {vulnerability.title} &bull; <span className="font-mono text-brand-300">{vulnerability.cweId || "CWE-SECURITY"}</span>
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close remediation studio"
            className="min-h-[44px] min-w-[44px] flex items-center justify-center rounded-lg text-slate-400 hover:text-white hover:bg-navy-800 transition-colors shrink-0"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Modal Body */}
        <div data-dialog-body className="p-4 sm:p-6 space-y-6 overflow-y-auto flex-1">
          {/* Studio Mode Switcher */}
          <div role="tablist" aria-label="Remediation studio mode" className="flex flex-wrap items-center gap-2 border-b border-navy-800 pb-3">
            <button
              type="button"
              role="tab"
              aria-selected={studioTab === "code"}
              onClick={() => setStudioTab("code")}
              className={`min-h-[44px] px-3 py-1.5 rounded-lg text-xs font-semibold transition-colors flex items-center gap-1.5 ${
                studioTab === "code"
                  ? "bg-brand-500/20 text-brand-300 border border-brand-500/40"
                  : "text-slate-400 hover:text-white bg-navy-950/50 border border-navy-800"
              }`}
            >
              <FileCode className="w-3.5 h-3.5" />
              <span>Code Patch &amp; PR</span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={studioTab === "waf"}
              onClick={handleSelectWafTab}
              className={`min-h-[44px] px-3 py-1.5 rounded-lg text-xs font-semibold transition-colors flex items-center gap-1.5 ${
                studioTab === "waf"
                  ? "bg-emerald-500/20 text-emerald-300 border border-emerald-500/40"
                  : "text-slate-400 hover:text-white bg-navy-950/50 border border-navy-800"
              }`}
            >
              <Shield className="w-3.5 h-3.5" />
              <span>Virtual Patch (WAF)</span>
            </button>
          </div>

          {studioTab === "waf" ? (
            <WafVirtualPatchPanel
              wafPlatform={wafPlatform}
              onSelectPlatform={setWafPlatform}
              wafBundle={wafBundle}
              isLoadingWaf={isLoadingWaf}
              wafError={wafError}
              canOperate={canOperate}
              copiedWaf={copiedWafPlatform === wafPlatform}
              onCopyWaf={async () => {
                if (!wafBundle) return;
                const generation = operationGeneration.current;
                const copyAttempt = ++wafCopyAttempt.current;
                const ok = await copyTextToClipboard(wafBundle[wafPlatform]);
                if (!ok || generation !== operationGeneration.current || copyAttempt !== wafCopyAttempt.current) return;
                setCopiedWafPlatform(wafPlatform);
                if (wafTimerRef.current) clearTimeout(wafTimerRef.current);
                wafTimerRef.current = setTimeout(() => setCopiedWafPlatform(null), 2000);
              }}
            />
          ) : (
            <CodeRemediationPanel
              diffLines={diffLines}
              copiedPatch={copiedPatch}
              onCopyUnifiedDiff={handleCopyUnifiedDiff}
              canOperate={canOperate}
              repo={repo}
              onRepoChange={setRepo}
              targetFilePath={targetFilePath}
              onTargetFilePathChange={setTargetFilePath}
              replacementContent={replacementContent}
              onReplacementContentChange={setReplacementContent}
              githubToken={githubToken}
              onGithubTokenChange={setGithubToken}
              expectedBaseSha={expectedBaseSha}
              onExpectedBaseShaChange={setExpectedBaseSha}
              expectedFileSha={expectedFileSha}
              onExpectedFileShaChange={setExpectedFileSha}
              canWrite={sessionUser.loaded && sessionUser.role === "ADMIN"}
              isDryRun={isDryRun}
              onDryRunChange={setIsDryRun}
              isSubmittingPr={isSubmittingPr}
              prResult={prResult}
              onDispatchPr={handleDispatchPr}
            />
          )}
        </div>

        {/* Modal Footer */}
        <div className="p-4 border-t border-navy-800 bg-navy-950/40 flex justify-end">
          <Button variant="outline" size="sm" onClick={onClose} className="text-xs">
            Close Studio
          </Button>
        </div>
      </div>
    </div>
  );
}

interface WafBundleDto {
  nginx: string;
  modsecurity: string;
  cloudflare: string;
  ruleCategory: string;
  ruleId: number;
}

function WafVirtualPatchPanel({
  wafPlatform,
  onSelectPlatform,
  wafBundle,
  isLoadingWaf,
  wafError,
  canOperate,
  copiedWaf,
  onCopyWaf,
}: {
  wafPlatform: WafPlatform;
  onSelectPlatform: (plat: WafPlatform) => void;
  wafBundle: WafBundleDto | null;
  isLoadingWaf: boolean;
  wafError: string | null;
  canOperate: boolean;
  copiedWaf: boolean;
  onCopyWaf: () => Promise<void>;
}) {
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div role="tablist" aria-label="WAF platform" className="flex flex-wrap items-center gap-2">
          {(["nginx", "modsecurity", "cloudflare"] as const).map((plat) => (
            <button
              key={plat}
              type="button"
              role="tab"
              aria-selected={wafPlatform === plat}
              onClick={() => onSelectPlatform(plat)}
              className={`min-h-[44px] px-3 py-1.5 rounded-md text-xs font-semibold capitalize border transition-colors ${
                wafPlatform === plat
                  ? "bg-brand-500/20 text-brand-300 border-brand-500/40"
                  : "bg-navy-950 text-slate-400 border-navy-800 hover:text-white"
              }`}
            >
              {WAF_PLATFORM_LABELS[plat]}
            </button>
          ))}
        </div>
        {wafBundle && (
          <div className="flex items-center gap-2">
            <Button
              variant="outline"
              size="sm"
              onClick={onCopyWaf}
              className="h-8 text-xs gap-1 border-navy-700"
            >
              {copiedWaf ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copiedWaf ? "Copied" : "Copy Rule"}</span>
            </Button>
            <Button
              variant="outline"
              size="sm"
              onClick={() => {
                const ext = wafPlatform === "cloudflare" ? "txt" : "conf";
                const blob = new Blob([wafBundle[wafPlatform]], { type: "text/plain;charset=utf-8" });
                const url = URL.createObjectURL(blob);
                const a = document.createElement("a");
                a.href = url;
                a.download = `veydris-${wafPlatform}-rule-${wafBundle.ruleId}.${ext}`;
                document.body.appendChild(a);
                a.click();
                document.body.removeChild(a);
                URL.revokeObjectURL(url);
              }}
              className="h-8 text-xs gap-1 border-navy-700"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Download</span>
            </Button>
          </div>
        )}
      </div>

      {isLoadingWaf && (
        <div className="p-6 rounded-xl border border-navy-800 bg-navy-950 text-xs text-slate-400">
          Synthesizing perimeter WAF virtual patch...
        </div>
      )}
      {!isLoadingWaf && wafBundle && (
        <div className="space-y-2">
          <div className="text-xs text-slate-300 flex items-center justify-between">
            <span>{wafBundle.ruleCategory}</span>
            <span className="font-mono text-brand-300">Rule ID #{wafBundle.ruleId}</span>
          </div>
          <pre className="p-4 rounded-xl border border-navy-800 bg-navy-950 font-mono text-xs text-emerald-300 overflow-x-auto leading-relaxed">
            {wafBundle[wafPlatform]}
          </pre>
        </div>
      )}
      {!isLoadingWaf && !wafBundle && (
        <div className="p-4 rounded-xl border border-rose-500/30 bg-rose-950/30 text-xs text-rose-300">
          {wafError || (canOperate
            ? "Unable to generate WAF virtual patch."
            : "Virtual Patch (WAF) generation requires OPERATOR or ADMIN role.")}
        </div>
      )}
    </div>
  );
}

function getDiffLineBg(type: DiffLine["type"]): string {
  if (type === "removed") return "bg-rose-950/40 text-rose-300 font-semibold";
  if (type === "added") return "bg-emerald-950/40 text-emerald-300 font-semibold";
  return "bg-transparent text-slate-300";
}

function CodeRemediationPanel({
  diffLines,
  copiedPatch,
  onCopyUnifiedDiff,
  canOperate,
  repo,
  onRepoChange,
  targetFilePath,
  onTargetFilePathChange,
  replacementContent,
  onReplacementContentChange,
  githubToken,
  onGithubTokenChange,
  expectedBaseSha,
  onExpectedBaseShaChange,
  expectedFileSha,
  onExpectedFileShaChange,
  canWrite,
  isDryRun,
  onDryRunChange,
  isSubmittingPr,
  prResult,
  onDispatchPr,
}: {
  diffLines: DiffLine[];
  copiedPatch: boolean;
  onCopyUnifiedDiff: () => Promise<void>;
  canOperate: boolean;
  repo: string;
  onRepoChange: (v: string) => void;
  targetFilePath: string;
  onTargetFilePathChange: (v: string) => void;
  replacementContent: string;
  onReplacementContentChange: (v: string) => void;
  githubToken: string;
  onGithubTokenChange: (v: string) => void;
  expectedBaseSha: string;
  onExpectedBaseShaChange: (v: string) => void;
  expectedFileSha: string;
  onExpectedFileShaChange: (v: string) => void;
  canWrite: boolean;
  isDryRun: boolean;
  onDryRunChange: (v: boolean) => void;
  isSubmittingPr: boolean;
  prResult: { success: boolean; mode?: string; branchName?: string; prUrl?: string; instructions?: string; error?: string; stage?: string; replacementSha256?: string } | null;
  onDispatchPr: (e: React.FormEvent) => Promise<void>;
}) {
  return (
    <>
      <div className="space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="text-xs font-semibold text-slate-200 flex items-center gap-1.5 min-w-0">
            <FileCode className="w-3.5 h-3.5 text-brand-400 shrink-0" />
            Illustrative remediation example
          </span>
          <Button
            variant="outline"
            size="sm"
            onClick={onCopyUnifiedDiff}
            className="min-h-[44px] sm:min-h-[28px] text-[11px] gap-1 border-navy-700"
          >
            {copiedPatch ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
            <span>{copiedPatch ? "Example Copied" : "Copy Example"}</span>
          </Button>
        </div>

        <div className="rounded-xl border border-navy-800 bg-navy-950 font-mono text-xs overflow-hidden">
          <div className="px-4 py-2 border-b border-navy-800 bg-navy-900/60 text-[11px] text-slate-300 flex flex-wrap items-center justify-between gap-2">
            <span className="min-w-0">Example pattern for this finding category</span>
            <span className="text-[10px] text-amber-400 font-semibold shrink-0">Adapt and test in your repository</span>
          </div>
          <div className="p-3 space-y-0.5 overflow-x-auto text-[11px] leading-relaxed">
            {diffLines.map((line, idx) => (
              <div key={idx} className={`px-2 py-0.5 rounded flex items-start gap-3 ${getDiffLineBg(line.type)}`}>
                <span className="text-slate-400 select-none w-5 text-right">{line.lineNum}</span>
                <pre className="font-mono whitespace-pre">{line.text}</pre>
              </div>
            ))}
          </div>
        </div>
      </div>

      <div className="p-4 rounded-xl bg-navy-950 border border-navy-800 space-y-2">
        <h4 className="text-xs font-semibold text-white flex items-center gap-1.5">
          <ShieldCheck className="w-4 h-4 text-slate-400" />
          Remediation verification paused
        </h4>
        <p className="text-xs text-slate-300">Examples and pull requests are not tested fixes. Independently review the actual code revision, affected deployment and regression results. Record the triage decision in the finding details; Veydris does not attest to the fix.</p>
      </div>

      <form onSubmit={onDispatchPr} className="space-y-4 pt-2 border-t border-navy-800">
        <div className="text-xs font-semibold text-slate-200 flex items-center gap-1.5">
          <GitPullRequest className="w-4 h-4 text-brand-400" />
          <span>Prepare a reviewed GitHub pull request</span>
        </div>

        <fieldset disabled={isSubmittingPr} className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div>
            <label htmlFor="remediation-repo" className="text-[11px] font-medium text-slate-400 block mb-1">
              Target Repository (owner/repo)
            </label>
            <input
              id="remediation-repo"
              type="text"
              required
              maxLength={120}
              value={repo}
              onChange={(e) => onRepoChange(e.target.value)}
              placeholder="org/project"
              className="w-full h-9 px-3 rounded-lg bg-navy-950 border border-navy-700 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-brand-500 font-mono"
            />
          </div>

          <div>
            <label htmlFor="remediation-filepath" className="text-[11px] font-medium text-slate-400 block mb-1">
              Repository File Path
            </label>
            <input
              id="remediation-filepath"
              type="text"
              required
              maxLength={500}
              value={targetFilePath}
              onChange={(e) => onTargetFilePathChange(e.target.value)}
              placeholder="src/security-patch.ts"
              className="w-full h-9 px-3 rounded-lg bg-navy-950 border border-navy-700 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-brand-500 font-mono"
            />
          </div>

        </fieldset>

        <label className="flex items-center gap-2 text-xs text-slate-300">
          <input type="checkbox" checked={!isDryRun} disabled={!canWrite || isSubmittingPr} onChange={(e) => onDryRunChange(!e.target.checked)} />
          Request a live draft PR (administrator and deployment approval required)
        </label>
        {!isDryRun && (
          <fieldset disabled={isSubmittingPr} className="space-y-3 rounded-lg border border-navy-700 p-3">
            <p className="text-xs text-slate-300">Use a repository-scoped credential with Contents and Pull requests write permissions. The server checks the reviewed base commit and existing file blob before any write. The credential and replacement content are sent to the server and GitHub only for this explicit operation.</p>
            <label className="block text-xs text-slate-300">Reviewed base commit SHA (main)
              <input type="text" required pattern="[0-9a-f]{40}" maxLength={40} value={expectedBaseSha} onChange={(e) => onExpectedBaseShaChange(e.target.value)} className="block w-full p-2 bg-navy-950 border border-navy-700 rounded font-mono" />
            </label>
            <label className="block text-xs text-slate-300">Reviewed existing file blob SHA
              <input type="text" required pattern="[0-9a-f]{40}" maxLength={40} value={expectedFileSha} onChange={(e) => onExpectedFileShaChange(e.target.value)} className="block w-full p-2 bg-navy-950 border border-navy-700 rounded font-mono" />
            </label>
            <label htmlFor="remediation-github-token" className="block text-xs text-slate-300">GitHub credential</label>
            <input id="remediation-github-token" type="password" autoComplete="off" required value={githubToken} onChange={(e) => onGithubTokenChange(e.target.value)} className="w-full p-2 bg-navy-950 border border-navy-700 rounded font-mono" />
            <p className="text-xs text-slate-400">Inspect GitHub before retrying any interrupted write. Keep this dialog open until the result is shown. The base branch can move; this is not merge approval.</p>
          </fieldset>
        )}

        <div className="space-y-1.5">
          <label htmlFor="remediation-file-content" className="text-xs font-medium text-slate-300">
            Complete replacement file content
          </label>
          <p id="remediation-file-content-help" className="text-[11px] text-slate-400 leading-relaxed">
            Paste the complete, reviewed file for the repository path above (up to 500 KB). The pull request replaces that file with exactly this content. The example above is a starting point for your own implementation.
          </p>
          <textarea
            id="remediation-file-content"
            required
            disabled={isSubmittingPr}
            rows={10}
            spellCheck={false}
            aria-describedby="remediation-file-content-help"
            value={replacementContent}
            onChange={(event) => onReplacementContentChange(event.target.value)}
            placeholder="Paste your complete replacement file here"
            className="w-full p-3 rounded-lg bg-navy-950 border border-navy-700 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-brand-500 font-mono resize-y"
          />
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
          <Button
            type="submit"
            variant="primary"
            size="sm"
            disabled={!canOperate || isSubmittingPr}
            title={canOperate ? "Prepare the reviewed file change" : "Requires OPERATOR or ADMIN role"}
            isLoading={isSubmittingPr}
            className="gap-2 text-xs"
          >
            <GitPullRequest className="w-3.5 h-3.5" />
            <span>{isDryRun ? "Preview Pull Request" : "Open draft pull request"}</span>
          </Button>
        </div>

        {prResult && (
          <div
            role={prResult.success ? "status" : "alert"}
            className={`p-3.5 rounded-lg border text-xs space-y-1 ${
              prResult.success
                ? "bg-emerald-950/40 border-emerald-500/40 text-emerald-300"
                : "bg-rose-950/40 border-rose-500/40 text-rose-300"
            }`}
          >
            <div className="font-semibold flex flex-wrap items-center justify-between gap-2">
              <span>{getPrResultMessage(prResult.success, prResult.mode !== "LIVE_PR")}</span>
              {prResult.mode === "LIVE_PR" && prResult.prUrl && (
                <a
                  href={prResult.prUrl}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1 text-[11px] text-brand-300 underline"
                >
                  <span>View on GitHub</span>
                  <ExternalLink className="w-3 h-3" />
                </a>
              )}
            </div>
            {prResult.branchName && (
              <p className="font-mono text-[11px] text-slate-300">
                Branch: <code className="text-white">{prResult.branchName}</code>
              </p>
            )}
            {prResult.stage && <p>Operation stage: {prResult.stage}</p>}
            {prResult.replacementSha256 && <p className="break-all font-mono">Replacement SHA-256: {prResult.replacementSha256}</p>}
            {prResult.error && <p className="text-[11px] text-rose-400">{prResult.error}</p>}
            {prResult.mode === "DRY_RUN" && prResult.instructions && (
              <pre className="mt-2 overflow-x-auto whitespace-pre-wrap break-words font-mono text-[11px] text-slate-300">{prResult.instructions}</pre>
            )}
          </div>
        )}
      </form>
    </>
  );
}
