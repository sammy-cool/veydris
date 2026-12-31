"use client";

import { useEffect, useRef, useState } from "react";
import { Download, FileText, RefreshCw } from "lucide-react";
import { TopHeader } from "@/components/layout/TopHeader";
import { Button } from "@/components/ui/Button";
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/Card";
import { useCurrentUser } from "@/hooks/useCurrentUser";
import { loadTargetPage, MAX_TARGET_PAGE, type TargetPage } from "@/lib/dashboard/targetPage";
import { summarizeRecordedPosture, hasRecordedPosture } from "@/lib/domain/targetAssessment";
import { loadReportSnapshot, loadReportDownload, type ReportSnapshot } from "@/lib/reports/reportClient";
import { reportTruncationLabel, type ReportFormat, type ReportScope } from "@/lib/reports/reportScope";

function saveReport(blob: Blob, format: ReportFormat) {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = `veydris-record-review-${new Date().toISOString().slice(0, 10)}.${format}`;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function ScopePicker({ workspaceId, selected, choose }: Readonly<{ workspaceId: string; selected: string | null; choose: (id: string | null) => void }>) {
  const [page, setPage] = useState(1);
  const [revision, setRevision] = useState(0);
  const [data, setData] = useState<TargetPage | null>(null);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    const controller = new AbortController();
    const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)]);
    setData(null); setFailed(false);
    void loadTargetPage(page, workspaceId, signal).then(result => {
      if (!signal.aborted) setData(result);
    }).catch(() => { if (!controller.signal.aborted) setFailed(true); });
    return () => controller.abort();
  }, [page, revision, workspaceId]);
  const current = data?.page === page ? data : null;
  const visible = current?.items.some(item => item.id === selected);
  return <Card className="no-print"><CardContent className="space-y-3">
    <label htmlFor="report-scope" className="block text-sm font-medium text-white">Report target scope</label>
    <select id="report-scope" className="min-h-11 w-full rounded-lg border border-navy-700 bg-navy-950 px-3 text-sm text-white focus-visible:ring-2 focus-visible:ring-brand-400" value={selected ?? ""} onChange={e => choose(e.target.value || null)}>
      <option value="">Workspace (bounded record review)</option>
      {selected && !visible && <option value={selected}>Selected target (outside this inventory page)</option>}
      {current?.items.map(item => <option key={item.id} value={item.id}>{item.name} — {item.environment}</option>)}
    </select>
    {failed && <p role="alert" className="text-sm text-rose-300">Target inventory unavailable. <button type="button" className="underline" onClick={() => setRevision(n => n + 1)}>Retry inventory</button></p>}
    {!failed && !current && <p role="status" className="text-sm text-slate-400">Loading target choices…</p>}
    {current && <div className="flex flex-wrap items-center gap-2">
      <p className="mr-auto text-xs text-slate-400">Inventory page {page} of {Math.max(1, current.totalPages)} · {current.total} reported targets</p>
      <Button size="sm" variant="outline" disabled={page === 1} onClick={() => setPage(n => n - 1)}>Previous targets</Button>
      <Button size="sm" variant="outline" disabled={page >= Math.min(MAX_TARGET_PAGE, current.totalPages)} onClick={() => setPage(n => n + 1)}>Next targets</Button>
    </div>}
  </CardContent></Card>;
}

function ReportSummary({ report }: Readonly<{ report: ReportSnapshot }>) {
  const posture = summarizeRecordedPosture(report.targets);
  const code = report.codeQuality;
  const total = report.summary.totalVulnerabilities;
  const resolution = total > 0 ? `${Math.round(report.summary.resolvedVulnerabilities / total * 100)}%` : "Not assessed";
  const metrics = [
    ["Returned targets", report.summary.totalTargets], ["Returned finding records", total],
    ["Open / in review", report.summary.activeVulnerabilities], ["Marked resolved", report.summary.resolvedVulnerabilities],
    ["Average recorded posture", posture.average === null ? "Not assessed" : `${posture.average}/100`],
    ["Recorded resolution share", resolution], ["Returned code analyses", code.totalAudits],
    ["Recorded gate pass rate", code.qualityGatePassRate === null ? "Not assessed" : `${code.qualityGatePassRate}%`],
  ];
  return <>
    <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
      {metrics.map(([label, value]) => <Card key={label}><CardContent className="p-4"><p className="text-xs text-slate-400">{label}</p><p className="mt-1 break-words text-lg font-semibold text-white">{value}</p></CardContent></Card>)}
    </div>
    <Card><CardHeader><CardTitle>Recorded evidence scope</CardTitle></CardHeader><CardContent className="space-y-2 text-sm text-slate-300">
      <p>Generated at {report.generatedAt} · {report.scope.targetId === null ? "Workspace scope" : `Target: ${report.targets[0]?.name ?? "Unavailable"}`}</p>
      <p>{reportTruncationLabel(report.truncation)} Counts describe returned records, not the entire inventory.</p>
      <p>Limits: 500 targets, 2,000 findings total within returned targets, 1,000 code analyses. Separate database reads are not a transactional snapshot.</p>
      <p>{posture.count} returned targets have recorded posture; {posture.unassessed} are unassessed. Recorded TLS valid: {posture.validTlsPercent === null ? "Not assessed" : `${posture.validTlsPercent}% of recorded targets`}. Neither is a current security test.</p>
      <p>Recorded code analyses: {code.passedGates} passed gates / {code.failedGates} failed gates; {code.totalLinesOfCode} accumulated lines, {code.totalTechnicalDebtHours} hours estimated debt. Repeated analyses may include the same code.</p>
    </CardContent></Card>
  </>;
}

function ReportDetails({ report }: Readonly<{ report: ReportSnapshot }>) {
  return <>
    <Card><CardHeader><CardTitle>Recorded target inventory</CardTitle></CardHeader><CardContent className="space-y-3">
      {report.targets.length === 0 && <p className="text-sm text-slate-300">No target records returned. No control assessment has been performed.</p>}
      {report.targets.map(target => <div key={target.id} className="grid gap-2 border-b border-navy-800 pb-3 last:border-0 sm:grid-cols-2">
        <div className="min-w-0"><p className="break-words font-medium text-white">{target.name}</p><p className="break-all text-xs text-slate-400">{target.url} · {target.environment}</p></div>
        <p className="text-sm text-slate-300">{hasRecordedPosture(target) ? `${target.securityScore}/100 recorded` : "Not assessed"} · TLS {target.sslStatus} · {target.vulnerabilities.length} returned findings</p>
      </div>)}
    </CardContent></Card>
    <Card><CardHeader><CardTitle>Framework review associations</CardTitle></CardHeader><CardContent className="space-y-3">
      {report.frameworks.map(framework => <details key={framework.id} className="rounded-lg border border-navy-800 p-3">
        <summary className="min-h-11 cursor-pointer text-sm font-medium text-white focus-visible:ring-2 focus-visible:ring-brand-400">{framework.name} · {framework.reviewRequiredCount} to review / {framework.notAssessedCount} not assessed</summary>
        <p className="mb-3 text-xs text-slate-400">{framework.description}</p>
        {framework.controls.map(control => <div key={control.id} className="border-t border-navy-800 py-2 text-sm text-slate-300"><p className="font-medium text-white">{control.id} · {control.name}</p><p>{control.status === "REVIEW_REQUIRED" ? "Review required" : "Not assessed"} — {control.note}</p></div>)}
      </details>)}
    </CardContent></Card>
  </>;
}

function ScopedReport({ workspaceId, targetId }: Readonly<ReportScope>) {
  const [report, setReport] = useState<ReportSnapshot | null>(null);
  const [loading, setLoading] = useState(true);
  const [revision, setRevision] = useState(0);
  const [error, setError] = useState("");
  const [exporting, setExporting] = useState<ReportFormat | null>(null);
  const [exportError, setExportError] = useState("");
  const exportRequest = useRef<AbortController | null>(null);
  useEffect(() => {
    const controller = new AbortController();
    const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(15_000)]);
    setReport(null); setError(""); setLoading(true);
    void loadReportSnapshot({ workspaceId, targetId }, signal).then(result => {
      if (!controller.signal.aborted) setReport(result);
    }).catch(() => {
      if (!controller.signal.aborted) setError("Report records unavailable for this scope.");
    }).finally(() => { if (!controller.signal.aborted) setLoading(false); });
    return () => { controller.abort(); exportRequest.current?.abort(); };
  }, [workspaceId, targetId, revision]);
  async function download(format: ReportFormat) {
    if (!report || exportRequest.current) return;
    const controller = new AbortController();
    exportRequest.current = controller;
    setExporting(format); setExportError("");
    const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(30_000)]);
    try {
      const blob = format === "json" ? new Blob([JSON.stringify(report, null, 2)], { type: "application/json" }) : await loadReportDownload(format, { workspaceId, targetId }, signal);
      if (!signal.aborted) saveReport(blob, format);
    } catch {
      if (!controller.signal.aborted) setExportError("Export unavailable. Request a fresh report before retrying.");
    } finally {
      exportRequest.current = null;
      if (!controller.signal.aborted) setExporting(null);
    }
  }
  if (loading) return <p role="status" className="p-4 text-sm text-slate-300">Loading recorded evidence…</p>;
  if (!report) return <Card><CardContent className="space-y-3"><p role="alert" className="text-sm text-rose-300">{error || "Report unavailable."}</p><Button size="sm" variant="outline" onClick={() => setRevision(n => n + 1)}>Retry report</Button></CardContent></Card>;
  return <>
    <Card className="no-print"><CardContent className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-3"><h2 className="font-semibold text-white">Evidence exports</h2><Button size="sm" variant="outline" disabled={exporting !== null} onClick={() => { setLoading(true); setRevision(n => n + 1); }}><RefreshCw className="mr-2 h-4 w-4" />Refresh report</Button></div>
      <p className="text-sm text-slate-300">JSON saves the displayed snapshot. CSV, SARIF and HTML query the selected scope again; records may change. HTML contains up to 50 individual finding rows and can be printed from your browser. SARIF contains record references, not source-code locations.</p>
      <div className="flex flex-wrap gap-2">{(["json", "csv", "sarif", "html"] as const).map(format => <Button key={format} variant="outline" size="sm" disabled={exporting !== null} isLoading={exporting === format} onClick={() => void download(format)}><Download className="mr-1 h-4 w-4" />{format.toUpperCase()}</Button>)}</div>
      {exportError && <p role="alert" className="text-sm text-rose-300">{exportError}</p>}
    </CardContent></Card>
    <ReportSummary report={report} />
    <ReportDetails report={report} />
    <p className="text-sm text-slate-400">Historical and manually recorded evidence remains unverified. This report is not a compliance audit, remediation verification, or release approval.</p>
  </>;
}

function ReportWorkspace({ workspaceId }: Readonly<{ workspaceId: string }>) {
  const [selected, setSelected] = useState<string | null>(null);
  return <div className="space-y-4 p-4 sm:p-6">
    <ScopePicker workspaceId={workspaceId} selected={selected} choose={setSelected} />
    <ScopedReport key={JSON.stringify([workspaceId, selected])} workspaceId={workspaceId} targetId={selected} />
  </div>;
}

export default function ReportsPage() {
  const user = useCurrentUser();
  return <div className="min-h-screen"><TopHeader workflow="reports" title="Reports & evidence" description="Review and export stored records and selected framework associations" glossaryKey="compliance" />
    {!user.loaded && <p role="status" className="p-6 text-sm text-slate-400">Loading workspace context…</p>}
    {user.loaded && !user.workspaceId && <p role="alert" className="p-6 text-sm text-slate-300"><FileText className="mr-2 inline h-4 w-4" />Workspace context unavailable. Sign in again to review reports.</p>}
    {user.loaded && user.workspaceId && <ReportWorkspace key={JSON.stringify([user.workspaceId, user.email, user.role])} workspaceId={user.workspaceId} />}
  </div>;
}
