"use client";

import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import Link from "next/link";
import { Globe, Plus, RefreshCw, ShieldAlert, Radio, Shield, Trash2 } from "lucide-react";
import { TopHeader } from "@/components/layout/TopHeader";
import { Button } from "@/components/ui/Button";
import { Card, CardContent } from "@/components/ui/Card";
import { Modal } from "@/components/ui/Modal";
import { TargetAuthorizationDossier } from "@/components/targets/TargetAuthorizationDossier";
import { useCurrentUser, type CurrentUserSession } from "@/hooks/useCurrentUser";
import { isAdminRole, isOperatorOrAdmin } from "@/config/rbac";
import { hasRecordedPosture, summarizeRecordedPosture } from "@/lib/domain/targetAssessment";
import { createTargetActionLock, loadTargetPage, MAX_TARGET_PAGE, type TargetPage } from "@/lib/dashboard/targetPage";
import { formatDate } from "@/lib/utils";
import type { TargetDto } from "@/types";

const fieldClass = "min-h-11 w-full min-w-0 rounded-lg border border-navy-700 bg-navy-950 px-3 text-sm text-white focus-visible:ring-2 focus-visible:ring-brand-400";
const unknownOutcome = "The operation could not be confirmed. Refresh the inventory and inspect recorded state before retrying.";

type TargetAction = "register" | "simulate" | "delete" | "waf";
type InventoryState = { status: "loading" | "unavailable" } | { status: "ready"; data: TargetPage };

async function requireSuccess(response: Response) {
  if (response.ok) return;
  // A server error may follow a committed mutation. Never claim it did not happen.
  if (response.status >= 500) throw new Error(unknownOutcome);
  const body = await response.json().catch(() => null);
  throw new Error(typeof body?.error === "string" ? body.error.slice(0, 300) : `Request rejected (HTTP ${response.status}).`);
}

function downloadWaf(text: string, target: TargetDto) {
  const url = URL.createObjectURL(new Blob([text], { type: "text/plain;charset=utf-8" }));
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = `veydris-${target.name.toLowerCase().replace(/[^a-z0-9]+/g, "-")}-waf.conf`;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function InventoryCard({ target, busy, canOperate, canAdmin, simulate, waf, remove }: Readonly<{
  target: TargetDto; busy: boolean; canOperate: boolean; canAdmin: boolean;
  simulate: (target: TargetDto) => void; waf: (target: TargetDto) => void; remove: (target: TargetDto) => void;
}>) {
  const recorded = hasRecordedPosture(target);
  const counts = target._count;
  return <Card><CardContent className="space-y-4 p-4 sm:p-5">
    <div className="flex items-start justify-between gap-3">
      <div className="min-w-0 space-y-1">
        <h3 className="font-semibold text-white break-words">{target.name}</h3>
        <p className="font-mono text-xs text-slate-400 break-all">{target.url}</p>
      </div>
      <span className="rounded border border-navy-700 px-2 py-1 text-xs capitalize text-slate-300">{target.environment}</span>
    </div>
    <dl className="grid grid-cols-2 gap-3 text-sm">
      <div><dt className="text-xs text-slate-400">Recorded posture (unverified)</dt><dd className="font-medium text-white">{recorded ? `${target.securityScore}/100` : "Not assessed"}</dd></div>
      <div><dt className="text-xs text-slate-400">Recorded TLS status</dt><dd className="text-white">{target.sslStatus}</dd></div>
      <div><dt className="text-xs text-slate-400">Last recorded assessment</dt><dd className="text-white">{target.lastScannedAt ? formatDate(target.lastScannedAt) : "Not recorded"}</dd></div>
      <div><dt className="text-xs text-slate-400">Associated scan records</dt><dd className="text-white">{counts?.scanJobs ?? "Unknown"}</dd></div>
    </dl>
    <div className="flex flex-wrap gap-x-4 gap-y-2 border-t border-navy-800 pt-3 text-sm">
      <Link className="text-brand-400 hover:underline" href={`/dashboard/vulnerabilities?targetId=${encodeURIComponent(target.id)}`}>{counts?.vulnerabilities ?? "Unknown"} finding records</Link>
      <span className="text-slate-400">{counts?.codeAnalyses ?? "Unknown"} associated code analyses</span>
    </div>
    {canOperate && <div className="flex flex-wrap gap-2">
      <Button variant="outline" size="sm" disabled={busy} onClick={() => simulate(target)}><Radio className="mr-1 h-4 w-4" />Simulate</Button>
      <Button variant="outline" size="sm" disabled={busy} onClick={() => waf(target)}><Shield className="mr-1 h-4 w-4" />WAF example</Button>
      {canAdmin && <Button variant="ghost" size="sm" disabled={busy} aria-label={`Delete target ${target.name}`} onClick={() => remove(target)}><Trash2 className="mr-1 h-4 w-4" />Delete</Button>}
    </div>}
  </CardContent></Card>;
}

function InventorySummary({ data }: Readonly<{ data: TargetPage }>) {
  const posture = summarizeRecordedPosture(data.items);
  return <div className="grid gap-3 sm:grid-cols-3">
    <Card><CardContent className="p-4"><p className="text-xs text-slate-400">Workspace targets (reported total)</p><p className="mt-1 text-2xl font-semibold text-white">{data.total}</p></CardContent></Card>
    <Card><CardContent className="p-4"><p className="text-xs text-slate-400">Page average recorded posture</p><p className="mt-1 text-xl font-semibold text-white">{posture.average === null ? "Not assessed" : `${posture.average}/100`}</p><p className="text-xs text-slate-400">{posture.count} recorded · {posture.unassessed} unassessed</p></CardContent></Card>
    <Card><CardContent className="p-4"><p className="text-xs text-slate-400">Page recorded TLS status</p><p className="mt-1 text-xl font-semibold text-white">{posture.validTlsPercent === null ? "Not assessed" : `${posture.validTlsPercent}% recorded valid`}</p><p className="text-xs text-slate-400">Historical records, not current certificate checks</p></CardContent></Card>
  </div>;
}

function Inventory({ user, workspaceId }: Readonly<{ user: CurrentUserSession; workspaceId: string }>) {
  const canOperate = isOperatorOrAdmin(user.role);
  const canAdmin = isAdminRole(user.role);
  const [page, setPage] = useState(1);
  const [revision, setRevision] = useState(0);
  const [state, setState] = useState<InventoryState>({ status: "loading" });
  const [activeAction, setActiveAction] = useState<TargetAction | null>(null);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  const [addOpen, setAddOpen] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<TargetDto | null>(null);
  const [deleteConfirmed, setDeleteConfirmed] = useState(false);
  const lock = useRef(createTargetActionLock());
  const actionController = useRef<AbortController | null>(null);
  const active = useRef(true);
  const busy = activeAction !== null;
  const data = state.status === "ready" && state.data.page === page ? state.data : null;

  const reload = useCallback(() => { setState({ status: "loading" }); setRevision(n => n + 1); }, []);
  useEffect(() => {
    active.current = true;
    return () => { active.current = false; actionController.current?.abort(); };
  }, []);
  useEffect(() => {
    let disposed = false;
    const controller = new AbortController();
    const deadline = setTimeout(() => controller.abort(), 10_000);
    setState({ status: "loading" });
    loadTargetPage(page, workspaceId, controller.signal).then(result => {
      if (!disposed) setState({ status: "ready", data: result });
    }).catch(() => { if (!disposed) setState({ status: "unavailable" }); }).finally(() => clearTimeout(deadline));
    return () => { disposed = true; controller.abort(); clearTimeout(deadline); };
  }, [page, revision, workspaceId]);

  function changePage(next: number) {
    if (busy) return;
    setState({ status: "loading" });
    setPage(next);
    setError("");
    setNotice("");
  }

  async function runAction(kind: TargetAction, work: (signal: AbortSignal) => Promise<string>) {
    if (!lock.current.acquire()) return;
    const controller = new AbortController();
    actionController.current = controller;
    const deadline = setTimeout(() => controller.abort(), 30_000);
    setActiveAction(kind);
    setError("");
    setNotice("");
    try {
      const result = await work(controller.signal);
      controller.signal.throwIfAborted();
      if (active.current) setNotice(result);
    } catch (err) {
      if (active.current) setError(err instanceof Error && err.name === "Error" ? err.message : unknownOutcome);
    } finally {
      clearTimeout(deadline);
      lock.current.release();
      if (actionController.current === controller) actionController.current = null;
      if (active.current) { setActiveAction(null); if (kind !== "waf") reload(); }
    }
  }

  function register(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const fields = new FormData(event.currentTarget);
    void runAction("register", async signal => {
      const response = await fetch("/api/targets", { method: "POST", signal, headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name: fields.get("name"), url: fields.get("url"), environment: fields.get("environment") }) });
      await requireSuccess(response);
      signal.throwIfAborted();
      setAddOpen(false);
      setPage(1);
      return "Target registration confirmed. No network assessment was performed.";
    });
  }
  function simulate(target: TargetDto) {
    void runAction("simulate", async signal => {
      const response = await fetch("/api/scans?wait=true", { method: "POST", signal, headers: { "Content-Type": "application/json" }, body: JSON.stringify({ targetId: target.id, profile: "OWASP_TOP_10", mockMode: true }) });
      await requireSuccess(response);
      return "Simulation request accepted. Inspect scan records for its outcome.";
    });
  }
  function waf(target: TargetDto) {
    void runAction("waf", async signal => {
      const response = await fetch("/api/remediation/waf", { method: "POST", signal, headers: { "Content-Type": "application/json" }, body: JSON.stringify({ targetId: target.id, format: "nginx", download: true }) });
      await requireSuccess(response);
      signal.throwIfAborted();
      const contentType = response.headers.get("content-type")?.split(";", 1)[0].trim().toLowerCase();
      if (contentType !== "text/plain") {
        throw new Error("The server did not return a configuration file.");
      }
      const text = await response.text();
      signal.throwIfAborted();
      downloadWaf(text, target);
      return "WAF example export requested. Review and test before applying.";
    });
  }
  function remove() {
    if (!deleteTarget || !deleteConfirmed) return;
    const target = deleteTarget;
    void runAction("delete", async signal => {
      const response = await fetch(`/api/targets?id=${encodeURIComponent(target.id)}`, { method: "DELETE", signal });
      await requireSuccess(response);
      signal.throwIfAborted();
      setDeleteTarget(null);
      setDeleteConfirmed(false);
      return "Target deletion confirmed. Review remaining records.";
    });
  }

  return <div className="flex min-h-screen flex-col">
    <TopHeader workflow="targets" title="Target inventory" description="Registered assets, recorded evidence and authorization planning" glossaryKey="asm" />
    <div className="flex-1 space-y-5 p-4 sm:p-6">
      <div className="rounded-xl border border-navy-800 bg-navy-900 p-4 text-sm text-slate-300"><strong className="text-white">Inventory only.</strong> Registration is not ownership verification. Live scanning, discovery and direct health refresh are paused. Associations are stored records, not verified attack paths.</div>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-lg font-semibold text-white">Registered assets</h2>
        <div className="flex flex-wrap gap-2"><Button size="sm" variant="outline" disabled={busy || state.status === "loading"} onClick={reload}><RefreshCw className="mr-1 h-4 w-4" />Refresh</Button>{canOperate && <Button size="sm" disabled={busy} onClick={() => { setError(""); setAddOpen(true); }}><Plus className="mr-1 h-4 w-4" />Add Target Domain</Button>}</div>
      </div>
      {notice && <p role="status" className="text-sm text-slate-300">{notice}</p>}
      {busy && <p role="status" className="text-sm text-slate-300">Operation in progress: {activeAction}. Do not submit again.</p>}
      {error && !addOpen && !deleteTarget && <p role="alert" className="rounded-lg border border-rose-500/30 p-3 text-sm text-rose-300">{error}</p>}
      {state.status === "loading" && <p role="status" className="text-sm text-slate-400">Loading target records…</p>}
      {state.status === "unavailable" && <Card><CardContent className="space-y-3 p-5"><p role="alert" className="text-sm text-slate-300">Target records unavailable. No inventory totals are established.</p><Button variant="outline" disabled={busy} onClick={reload}>Retry</Button></CardContent></Card>}
      {data && <>
        <InventorySummary data={data} />
        <div className="flex flex-wrap items-center justify-between gap-2 text-sm text-slate-400" aria-live="polite"><span>Page {page} of {Math.max(1, data.totalPages)} · {data.items.length} returned records</span><div className="flex gap-2"><Button variant="outline" size="sm" disabled={busy || page <= 1} onClick={() => changePage(page - 1)}>Previous</Button><Button variant="outline" size="sm" disabled={busy || page >= Math.min(MAX_TARGET_PAGE, data.totalPages)} onClick={() => changePage(page + 1)}>Next</Button></div></div>
        {data.totalPages > MAX_TARGET_PAGE && <p className="text-xs text-slate-400">Navigation is limited to the first {MAX_TARGET_PAGE} pages.</p>}
        {data.items.length === 0 && <Card><CardContent className="p-6 text-sm text-slate-400"><Globe className="mb-2 h-6 w-6" />No targets returned for this page. {page > 1 && <Button variant="outline" size="sm" disabled={busy} onClick={() => changePage(1)}>First page</Button>}</CardContent></Card>}
        <div className="grid gap-4 md:grid-cols-2 2xl:grid-cols-3">{data.items.map(target => <InventoryCard key={target.id} target={target} busy={busy} canOperate={canOperate} canAdmin={canAdmin} simulate={simulate} waf={waf} remove={item => { setDeleteConfirmed(false); setError(""); setDeleteTarget(item); }} />)}</div>
        <p className="text-xs text-slate-400">Page summaries exclude unassessed targets. Associated finding counts include all recorded dispositions. Pages and totals can change as records change.</p>
        {canAdmin && !busy && data.items.length > 0 && <TargetAuthorizationDossier key={`${workspaceId}:${page}`} targets={data.items} workspaceId={workspaceId} />}
      </>}
    </div>
    <Modal isOpen={addOpen} onClose={() => { if (!busy) { setAddOpen(false); setError(""); } }} title="Add Monitored Target" description="Register asset metadata without starting network activity.">
      <form className="space-y-4" onSubmit={register}>
        <label className="block space-y-1 text-sm text-slate-300">Target name<input name="name" className={fieldClass} required maxLength={120} disabled={busy} /></label>
        <label className="block space-y-1 text-sm text-slate-300">Target URL<input name="url" className={fieldClass} required maxLength={500} disabled={busy} placeholder="https://app.example.com" /></label>
        <label className="block space-y-1 text-sm text-slate-300">Environment<select name="environment" className={fieldClass} disabled={busy}><option value="production">Production</option><option value="staging">Staging</option><option value="development">Development</option></select></label>
        {error && <p role="alert" className="text-sm text-rose-300">{error}</p>}
        <Button type="submit" isLoading={activeAction === "register"} disabled={busy}>Register Target</Button>
      </form>
    </Modal>
    <Modal isOpen={Boolean(deleteTarget)} onClose={() => { if (!busy) { setDeleteTarget(null); setDeleteConfirmed(false); setError(""); } }} title="Delete Monitored Target" description="This removes the selected inventory record and associated records.">
      <div className="space-y-4 text-sm text-slate-300"><p className="flex items-start gap-2"><ShieldAlert className="h-5 w-5 shrink-0 text-rose-400" /><span>Delete <strong className="text-white">{deleteTarget?.name}</strong>? Associated scan jobs, findings, compliance audits and authorization records are deleted. Code analyses are detached; audit logs are retained under the existing retention policy.</span></p>
        <label className="flex items-start gap-2"><input type="checkbox" checked={deleteConfirmed} disabled={busy} onChange={e => setDeleteConfirmed(e.target.checked)} />I understand the associated record loss.</label>
        {error && <p role="alert" className="text-sm text-rose-300">{error}</p>}
        <Button variant="danger" disabled={busy || !deleteConfirmed} isLoading={activeAction === "delete"} onClick={remove}>Delete Target</Button>
      </div>
    </Modal>
  </div>;
}

export default function TargetsPage() {
  const user = useCurrentUser();
  if (!user.loaded) return <p role="status" className="p-6 text-sm text-slate-400">Loading workspace context…</p>;
  if (!user.workspaceId) return <p role="alert" className="p-6 text-sm text-slate-300">Workspace context unavailable. Sign in again to inspect registered targets.</p>;
  return <Inventory key={JSON.stringify([user.workspaceId, user.email, user.role])} user={user} workspaceId={user.workspaceId} />;
}
