// @vitest-environment jsdom

import { observeNavigation } from "./fixtures/observe-navigation";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import ReportsPage from "@/app/dashboard/reports/page";
import TargetsPage from "@/app/dashboard/targets/page";
import VulnerabilitiesPage from "@/app/dashboard/vulnerabilities/page";
import { useCurrentUser, type CurrentUserSession } from "@/hooks/useCurrentUser";
import type { ReportSnapshot } from "@/lib/reports/reportClient";
import { REPORT_EVIDENCE_BASIS, REPORT_LIMITS, REPORT_SCOPE_HEADER, type ReportScope } from "@/lib/reports/reportScope";
import type { TargetDto, VulnerabilityDto } from "@/types";
import { captureWorkspaceDownload } from "./fixtures/workspace-screen";

vi.mock("next/navigation", () => ({
  useSearchParams: () => new URLSearchParams(window.location.search),
}));
vi.mock("@/hooks/useCurrentUser", () => ({ useCurrentUser: vi.fn() }));
vi.mock("@/components/layout/TopHeader", () => ({ TopHeader: () => null }));
vi.mock("@/components/targets/TargetAuthorizationDossier", () => ({ TargetAuthorizationDossier: () => null }));

const session: CurrentUserSession = {
  name: "Review Operator", email: "reviewer@example.test", initials: "RO",
  role: "ADMIN", loaded: true, workspaceId: "workspace-a",
};
const target: TargetDto = {
  id: "target-a", workspaceId: session.workspaceId, name: "Staging service",
  url: "https://staging.example.test", environment: "staging", sslStatus: "Unassessed",
  securityScore: 0, createdAt: "2026-01-01T00:00:00Z", lastScannedAt: null,
  _count: { vulnerabilities: 0, scanJobs: 0, codeAnalyses: 0 },
};

const browserFetch = vi.fn<(url: string, init?: RequestInit) => Promise<Response>>();
const unexpected: string[] = [];

function mockRequests(handler: (url: URL, init: RequestInit) => Response | Promise<Response> | undefined) {
  browserFetch.mockImplementation(async (url, init = {}) => {
    const response = handler(new URL(url, "http://localhost"), init);
    if (response) return response;
    unexpected.push(`${init.method ?? "GET"} ${url}`);
    return new Response(null, { status: 500 });
  });
}

function inventory(items: TargetDto[], page = 1, total = items.length) {
  return Response.json({ items, page, total, limit: 50, totalPages: Math.ceil(total / 50) });
}

function snapshot(scope: ReportScope): ReportSnapshot {
  const targets: ReportSnapshot["targets"] = scope.targetId ? [{
    ...target, sslStatus: "Valid", securityScore: 85, lastScannedAt: "2026-01-01T00:00:00Z",
    vulnerabilities: [{
      title: "Recorded availability finding", severity: "LOW", cveId: null,
      cvssScore: 2.1, status: "RESOLVED", affectedUrl: target.url,
    }],
  }] : [];
  return {
    generatedAt: "2026-01-01T00:00:00Z", scope, platform: "Veydris",
    evidenceBasis: REPORT_EVIDENCE_BASIS, exportLimits: REPORT_LIMITS,
    truncation: { targets: false, findings: false, codeAnalyses: false },
    summary: {
      totalTargets: targets.length, totalVulnerabilities: targets.length,
      activeVulnerabilities: 0, resolvedVulnerabilities: targets.length,
    },
    codeQuality: {
      totalAudits: 0, passedGates: 0, failedGates: 0, qualityGatePassRate: null,
      totalLinesOfCode: 0, totalTechnicalDebtHours: 0,
    },
    frameworks: [{
      id: "review", name: "Framework review", status: "NOT_ASSESSED",
      complianceScore: null, reviewRequiredCount: 0, notAssessedCount: 1,
      passingControls: 0, totalControls: 1, description: "Recorded associations",
      controls: [{ id: "C1", name: "Monitoring", status: "NOT_ASSESSED", note: "Evidence missing" }],
    }],
    targets,
  };
}

function scopeHeader(scope: ReportScope) {
  return { [REPORT_SCOPE_HEADER]: encodeURIComponent(JSON.stringify([scope.workspaceId, scope.targetId])) };
}

function reportResponse(scope: ReportScope) {
  return Response.json(snapshot(scope), { headers: scopeHeader(scope) });
}

beforeEach(() => {
  window.history.replaceState(null, "", "/dashboard");
  vi.mocked(useCurrentUser).mockReturnValue(session);
  browserFetch.mockReset();
  vi.stubGlobal("fetch", browserFetch);
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  expect(unexpected.splice(0)).toEqual([]);
});

describe("target inventory records", () => {
  it("rejects a foreign workspace record, then distinguishes an empty successful retry", async () => {
    let available = false;
    mockRequests((url) => {
      if (url.pathname === "/api/targets") {
        return available ? inventory([]) : inventory([{ ...target, workspaceId: "workspace-b" }]);
      }
    });
    render(<TargetsPage />);

    expect(screen.getByText("Loading target records…")).toBeTruthy();
    expect((await screen.findByRole("alert")).textContent).toContain("No inventory totals are established");
    expect(screen.queryByText("Workspace targets (reported total)")).toBeNull();
    expect(screen.queryByRole("heading", { name: target.name })).toBeNull();

    available = true;
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText(/No targets returned for this page/)).toBeTruthy();
    expect(screen.getByText("Workspace targets (reported total)").nextElementSibling?.textContent).toBe("0");
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("retains input after a registration conflict and refreshes inventory after a successful retry", async () => {
    let outcome = 409;
    let records: TargetDto[] = [];
    mockRequests((url, init) => {
      if (url.pathname !== "/api/targets") return;
      if (init.method !== "POST") return inventory(records);
      if (outcome === 409) return Response.json({ error: "This target is already registered." }, { status: 409 });
      records = [target];
      return Response.json({ id: target.id }, { status: 201 });
    });
    render(<TargetsPage />);
    await screen.findByText(/No targets returned for this page/);
    fireEvent.click(screen.getByRole("button", { name: "Add Target Domain" }));
    const dialog = within(screen.getByRole("dialog", { name: "Add Monitored Target" }));
    fireEvent.change(dialog.getByRole("textbox", { name: "Target name" }), { target: { value: target.name } });
    fireEvent.change(dialog.getByRole("textbox", { name: "Target URL" }), { target: { value: target.url } });
    fireEvent.change(dialog.getByRole("combobox", { name: "Environment" }), { target: { value: "staging" } });
    fireEvent.click(dialog.getByRole("button", { name: "Register Target" }));

    expect((await dialog.findByRole("alert")).textContent).toBe("This target is already registered.");
    expect((dialog.getByRole("textbox", { name: "Target URL" }) as HTMLInputElement).value).toBe(target.url);
    outcome = 201;
    fireEvent.click(dialog.getByRole("button", { name: "Register Target" }));
    expect(await screen.findByRole("heading", { name: target.name })).toBeTruthy();
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(screen.getByText(/Target registration confirmed/)).toBeTruthy();

    const writes = browserFetch.mock.calls.filter(([, init]) => init?.method === "POST");
    expect(writes).toHaveLength(2);
    for (const [path, init] of writes) {
      expect(path).toBe("/api/targets");
      expect(JSON.parse(String(init?.body))).toEqual({
        name: target.name, url: target.url, environment: "staging",
      });
    }
  });

  it("requires fresh confirmation after closing the delete dialog and removes the selected record", async () => {
    let records = [target];
    mockRequests((url, init) => {
      if (url.pathname !== "/api/targets") return;
      if (init.method !== "DELETE") return inventory(records);
      expect(url.searchParams.get("id")).toBe(target.id);
      records = [];
      return Response.json({ success: true });
    });
    render(<TargetsPage />);

    fireEvent.click(await screen.findByRole("button", { name: `Delete target ${target.name}` }));
    const dialog = within(screen.getByRole("dialog", { name: "Delete Monitored Target" }));
    const confirmation = dialog.getByRole("checkbox") as HTMLInputElement;
    const submit = dialog.getByRole("button", { name: "Delete Target" }) as HTMLButtonElement;
    expect(submit.disabled).toBe(true);
    fireEvent.click(confirmation);
    expect(submit.disabled).toBe(false);
    fireEvent.click(dialog.getByRole("button", { name: "Close modal" }));
    expect(browserFetch.mock.calls.some(([, init]) => init?.method === "DELETE")).toBe(false);

    fireEvent.click(screen.getByRole("button", { name: `Delete target ${target.name}` }));
    const reopened = within(screen.getByRole("dialog", { name: "Delete Monitored Target" }));
    expect((reopened.getByRole("checkbox") as HTMLInputElement).checked).toBe(false);
    fireEvent.click(reopened.getByRole("checkbox"));
    fireEvent.click(reopened.getByRole("button", { name: "Delete Target" }));
    expect(await screen.findByText(/Target deletion confirmed/)).toBeTruthy();
    expect(await screen.findByText(/No targets returned for this page/)).toBeTruthy();
    expect(screen.queryByRole("heading", { name: target.name })).toBeNull();
  });

  it("ignores a late previous-workspace response after switching accounts", async () => {
    const pending = Promise.withResolvers<Response>();
    const other = { ...target, id: "target-b", name: "Other service", workspaceId: "workspace-b" };
    let reads = 0;
    mockRequests((url) => {
      if (url.pathname === "/api/targets") {
        reads += 1;
        return reads === 1 ? pending.promise : inventory([other]);
      }
    });
    const view = render(<TargetsPage />);
    await waitFor(() => expect(browserFetch).toHaveBeenCalledTimes(1));
    const previousSignal = browserFetch.mock.calls[0][1]?.signal;
    vi.mocked(useCurrentUser).mockReturnValue({ ...session, workspaceId: "workspace-b" });
    view.rerender(<TargetsPage />);
    expect(await screen.findByRole("heading", { name: other.name })).toBeTruthy();
    expect(previousSignal?.aborted).toBe(true);

    await act(async () => pending.resolve(inventory([target])));
    expect(screen.queryByRole("heading", { name: target.name })).toBeNull();
    expect(screen.getByRole("heading", { name: other.name })).toBeTruthy();
  });

  it.each([
    { role: "OPERATOR", canWrite: true },
    { role: "AUDITOR", canWrite: false },
  ] as const)("shows $role the inventory with appropriate mutation controls", async ({ role, canWrite }) => {
    vi.mocked(useCurrentUser).mockReturnValue({ ...session, role });
    mockRequests((url) => url.pathname === "/api/targets" ? inventory([target]) : undefined);
    render(<TargetsPage />);

    expect(await screen.findByRole("heading", { name: target.name })).toBeTruthy();
    expect(Boolean(screen.queryByRole("button", { name: "Add Target Domain" }))).toBe(canWrite);
    expect(screen.queryByRole("button", { name: `Delete target ${target.name}` })).toBeNull();
    expect(screen.getAllByText("Not assessed")).toHaveLength(3);
  });
});

describe("record reviews and exports", () => {
  const workspaceScope: ReportScope = { workspaceId: "workspace-a", targetId: null };
  const targetScope: ReportScope = { ...workspaceScope, targetId: target.id };

  it("distinguishes truncated evidence from a complete report and preserves the review count", async () => {
    const data = snapshot(workspaceScope);
    const framework = data.frameworks[0];
    framework.controls[0].status = "REVIEW_REQUIRED";
    framework.reviewRequiredCount = 1;
    framework.notAssessedCount = 0;
    data.truncation = { targets: true, findings: true, codeAnalyses: true };
    mockRequests((url) => {
      if (url.pathname === "/api/targets") return inventory([]);
      if (url.pathname === "/api/reports") return Response.json(data, { headers: scopeHeader(workspaceScope) });
    });
    render(<ReportsPage />);

    expect(await screen.findByText(/Record limits reached: targets, findings within returned targets, code analyses/)).toBeTruthy();
    expect(screen.getByText("Framework review · 1 to review / 0 not assessed")).toBeTruthy();
  });

  it("rejects a report when its control status has the wrong type", async () => {
    const data = snapshot(workspaceScope);
    const framework = data.frameworks[0];
    mockRequests((url) => {
      if (url.pathname === "/api/targets") return inventory([]);
      if (url.pathname === "/api/reports") return Response.json({
        ...data,
        frameworks: [{ ...framework, controls: [{ ...framework.controls[0], status: ["NOT_ASSESSED"] }] }],
      }, { headers: scopeHeader(workspaceScope) });
    });
    render(<ReportsPage />);

    expect(await screen.findByText("Report records unavailable for this scope.")).toBeTruthy();
    expect(screen.queryByText(/Framework review/)).toBeNull();
  });

  it("stops a scoped export on target changes and discards its late response", async () => {
    const pending = Promise.withResolvers<Response>();
    const download = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    let exportSignal: AbortSignal | null | undefined;
    mockRequests((url, init) => {
      if (url.pathname === "/api/targets") return inventory([target]);
      if (url.pathname !== "/api/reports") return;
      if (url.searchParams.get("format") === "json") {
        return reportResponse(url.searchParams.has("targetId") ? targetScope : workspaceScope);
      }
      expect(url.searchParams.get("targetId")).toBe(target.id);
      expect(url.searchParams.get("format")).toBe("csv");
      exportSignal = init.signal;
      return pending.promise;
    });
    render(<ReportsPage />);
    const picker = screen.getByRole("combobox", { name: "Report target scope" });
    await screen.findByRole("option", { name: /Staging service/ });
    fireEvent.change(picker, { target: { value: target.id } });
    await screen.findByText(/Target: Staging service/);
    fireEvent.click(screen.getByRole("button", { name: "CSV" }));
    await waitFor(() => expect(exportSignal?.aborted).toBe(false));
    expect((screen.getByRole("button", { name: "JSON" }) as HTMLButtonElement).disabled).toBe(true);

    fireEvent.change(picker, { target: { value: "" } });
    expect(await screen.findByText(/No target records returned/)).toBeTruthy();
    expect(exportSignal?.aborted).toBe(true);
    await act(async () => pending.resolve(new Response("resolved", {
      headers: { ...scopeHeader(targetScope), "Content-Type": "text/csv" },
    })));
    expect(download).not.toHaveBeenCalled();
    expect(screen.queryByText(/Target: Staging service/)).toBeNull();
  });

  it("blocks foreign-scope previews and downloads, then permits a valid scoped file", async () => {
    const create = vi.fn(() => "blob:report");
    const revoke = vi.fn();
    vi.stubGlobal("URL", class extends URL {
      static override readonly createObjectURL = create;
      static override readonly revokeObjectURL = revoke;
    });
    const download = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    const foreign = { ...targetScope, workspaceId: "workspace-b" };
    let matching = false;
    mockRequests((url) => {
      if (url.pathname === "/api/targets") return inventory([target]);
      if (url.pathname !== "/api/reports") return;
      if (url.searchParams.get("format") === "json") {
        if (!url.searchParams.has("targetId")) return reportResponse(workspaceScope);
        // The body can look valid even when the service returns another scope's header.
        return Response.json(snapshot(targetScope), { headers: scopeHeader(matching ? targetScope : foreign) });
      }
      return new Response("status\nresolved\n", {
        headers: { ...scopeHeader(matching ? targetScope : foreign), "Content-Type": "text/csv; charset=utf-8" },
      });
    });
    render(<ReportsPage />);
    await screen.findByRole("option", { name: /Staging service/ });
    fireEvent.change(screen.getByRole("combobox", { name: "Report target scope" }), { target: { value: target.id } });
    expect((await screen.findByRole("alert")).textContent).toContain("Report records unavailable");
    expect(screen.queryByRole("button", { name: "CSV" })).toBeNull();

    matching = true;
    fireEvent.click(screen.getByRole("button", { name: "Retry report" }));
    expect(await screen.findByText(/Target: Staging service/)).toBeTruthy();
    expect(screen.getByText(/85\/100 recorded/)).toBeTruthy();
    matching = false;
    fireEvent.click(screen.getByRole("button", { name: "CSV" }));
    expect((await screen.findByRole("alert")).textContent).toContain("Export unavailable");
    expect(download).not.toHaveBeenCalled();

    matching = true;
    fireEvent.click(screen.getByRole("button", { name: "CSV" }));
    await waitFor(() => expect(download).toHaveBeenCalledOnce());
    expect(create).toHaveBeenCalledWith(expect.objectContaining({ type: "text/csv;charset=utf-8" }));
    expect(screen.queryByRole("alert")).toBeNull();
  });
});

describe("recorded findings", () => {
  const finding: VulnerabilityDto = {
    id: "finding-a", targetId: target.id, title: "Previously recorded issue",
    affectedUrl: target.url, httpMethod: "GET", cvssScore: 2.1, severity: "LOW",
    description: "Synthetic record for triage.", status: "OPEN", detectedAt: target.createdAt,
  };

  function findings(items: VulnerabilityDto[]) {
    return Response.json({ page: 1, limit: 50, items, total: items.length, totalPages: items.length ? 1 : 0 });
  }

  it("preserves the requested filter and suppresses exports when a response contains another target", async () => {
    window.history.replaceState(null, "", `/dashboard/vulnerabilities?targetId=${target.id}`);
    let matching = false;
    mockRequests((url) => {
      if (url.pathname === "/api/targets") return new Response(null, { status: 503 });
      if (url.pathname !== "/api/vulnerabilities") return;
      expect(url.searchParams.get("targetId")).toBe(target.id);
      return findings([matching ? finding : { ...finding, targetId: "target-b" }]);
    });
    render(<VulnerabilitiesPage />);
    expect(await screen.findByText(/Target choices unavailable/)).toBeTruthy();
    expect(await screen.findByText(/Finding records unavailable/)).toBeTruthy();
    expect(screen.queryByText(finding.title)).toBeNull();
    expect((screen.getByRole("button", { name: "Export page CSV" }) as HTMLButtonElement).disabled).toBe(true);

    matching = true;
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText(finding.title)).toBeTruthy();
    expect((screen.getByRole("button", { name: "Export page CSV" }) as HTMLButtonElement).disabled).toBe(false);
  });

  it("refreshes the recorded disposition after an uncertain write without issuing a duplicate mutation", async () => {
    let record = finding;
    mockRequests((url, init) => {
      if (url.pathname === "/api/targets") return Response.json([{ id: target.id, name: target.name }]);
      if (url.pathname !== "/api/vulnerabilities") return;
      if (init.method !== "PATCH") return findings([record]);
      record = { ...record, status: "IN_REVIEW" };
      return new Response(null, { status: 502 });
    });
    render(<VulnerabilitiesPage />);
    fireEvent.click(await screen.findByRole("button", { name: "Review" }));
    const drawer = within(screen.getByRole("dialog", { name: finding.title }));
    fireEvent.click(drawer.getByRole("button", { name: "Move to In Review" }));
    expect((await screen.findByRole("alert")).textContent).toContain("Status update outcome not confirmed");
    expect(await screen.findByRole("cell", { name: "IN_REVIEW" })).toBeTruthy();
    expect(screen.queryByRole("dialog", { name: finding.title })).toBeNull();
    const writes = browserFetch.mock.calls.filter(([, init]) => init?.method === "PATCH");
    expect(writes).toHaveLength(1);
    expect(JSON.parse(String(writes[0][1]?.body))).toEqual({ id: finding.id, status: "IN_REVIEW" });
  });

  it("keeps finding review available to auditors without granting mutation controls", async () => {
    vi.mocked(useCurrentUser).mockReturnValue({ ...session, role: "AUDITOR" });
    mockRequests((url) => {
      if (url.pathname === "/api/targets") return Response.json([]);
      if (url.pathname === "/api/vulnerabilities") return findings([finding]);
    });
    render(<VulnerabilitiesPage />);
    fireEvent.click(await screen.findByRole("button", { name: "Review" }));
    const drawer = within(screen.getByRole("dialog", { name: finding.title }));
    expect(drawer.getByText(finding.description)).toBeTruthy();
    expect(drawer.queryByRole("button", { name: "Record Resolution" })).toBeNull();
    expect(drawer.queryByRole("button", { name: "Delete" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Remediation" })).toBeNull();
  });
  it("waits for a resolved workspace and discards the previous workspace's records and drawer", async () => {
    let items = [finding];
    vi.mocked(useCurrentUser).mockReturnValue({ ...session, loaded: false });
    mockRequests((url) => {
      if (url.pathname === "/api/targets") return Response.json([]);
      if (url.pathname === "/api/vulnerabilities") return findings(items);
    });
    const view = render(<VulnerabilitiesPage />);
    expect(screen.getByRole("status").textContent).toContain("Loading workspace findings");
    expect(browserFetch).not.toHaveBeenCalled();
    vi.mocked(useCurrentUser).mockReturnValue(session);
    view.rerender(<VulnerabilitiesPage />);
    fireEvent.click(await screen.findByRole("button", { name: "Review" }));
    expect(screen.getByRole("dialog", { name: finding.title })).toBeTruthy();

    items = [{ ...finding, id: "new-finding", title: "Second workspace finding" }];
    vi.mocked(useCurrentUser).mockReturnValue({ ...session, workspaceId: "workspace-b" });
    view.rerender(<VulnerabilitiesPage />);
    expect(screen.queryByRole("dialog", { name: finding.title })).toBeNull();
    expect(screen.queryByText(finding.title)).toBeNull();
    expect(await screen.findByText("Second workspace finding")).toBeTruthy();
  });

  it("checks the committed page for CSV downloads and discards an export after filters change", async () => {
    const late = Promise.withResolvers<Response>();
    const csv = "Title,Status\nFixture,Open";
    let held = true;
    window.history.replaceState(null, "", "/dashboard/vulnerabilities?severity=LOW");
    mockRequests((url) => {
      if (url.pathname === "/api/targets") return Response.json([]);
      if (url.pathname !== "/api/vulnerabilities") return;
      if (url.searchParams.get("format") === "csv") {
        expect(url.searchParams.get("severity")).toBe(held ? "LOW" : "HIGH");
        return held ? late.promise : new Response(csv, { headers: { "Content-Type": "text/csv" } });
      }
      return findings([{ ...finding, severity: url.searchParams.get("severity") === "HIGH" ? "HIGH" : "LOW" }]);
    });
    const { create, revoke, filenames } = captureWorkspaceDownload();
    const view = render(<VulnerabilitiesPage />);
    await screen.findByText(finding.title);
    fireEvent.click(screen.getByRole("button", { name: "Export page CSV" }));
    const exportInit = browserFetch.mock.calls.find(([url]) => url.includes("format=csv"))?.[1];
    fireEvent.click(screen.getByRole("button", { name: "High" }));
    view.rerender(<VulnerabilitiesPage />);
    expect(window.location.search).toContain("severity=HIGH");
    expect(exportInit?.signal?.aborted).toBe(true);
    await act(async () => late.resolve(new Response(csv, { headers: { "Content-Type": "text/csv" } })));
    expect(create).not.toHaveBeenCalled();
    held = false;
    await screen.findByText(finding.title);
    fireEvent.click(screen.getByRole("button", { name: "Export page CSV" }));
    await waitFor(() => expect(filenames).toEqual([expect.stringMatching(/^veydris-findings-page-1-.*\.csv$/)]));
    expect(await create.mock.calls[0][0].text()).toBe(csv);
    expect(revoke).toHaveBeenCalledWith("blob:fixture-export");
  });

  it("requires confirmation before deleting a finding and reloads the confirmed inventory", async () => {
    let items = [finding];
    mockRequests((url, init) => {
      if (url.pathname === "/api/targets") return Response.json([]);
      if (url.pathname !== "/api/vulnerabilities") return;
      if (init.method !== "DELETE") return findings(items);
      expect(url.searchParams.get("id")).toBe(finding.id);
      items = [];
      return Response.json({ ok: true });
    });
    render(<VulnerabilitiesPage />);
    fireEvent.click(await screen.findByRole("button", { name: "Review" }));
    const drawer = within(screen.getByRole("dialog", { name: finding.title }));
    fireEvent.click(drawer.getByRole("button", { name: "Delete" }));
    const confirmation = () => within(screen.getByRole("dialog", { name: "Delete Vulnerability Record" }));
    fireEvent.click(confirmation().getByRole("button", { name: "Cancel" }));
    expect(browserFetch.mock.calls.some(([, init]) => init?.method === "DELETE")).toBe(false);
    fireEvent.click(drawer.getByRole("button", { name: "Delete" }));
    fireEvent.click(confirmation().getByRole("button", { name: "Delete Finding" }));
    await screen.findByText(/0 records on page 1/);
    expect(screen.queryByText(finding.title)).toBeNull();
    expect(browserFetch.mock.calls.filter(([, init]) => init?.method === "DELETE")).toHaveLength(1);
  });

  it("refreshes records after an uncertain deletion and keeps the surviving finding available", async () => {
    let reads = 0;
    mockRequests((url, init) => {
      if (url.pathname === "/api/targets") return Response.json([]);
      if (url.pathname !== "/api/vulnerabilities") return;
      if (init.method === "DELETE") return new Response(null, { status: 502 });
      reads += 1;
      return findings([finding]);
    });
    render(<VulnerabilitiesPage />);
    fireEvent.click(await screen.findByRole("button", { name: "Review" }));
    fireEvent.click(within(screen.getByRole("dialog", { name: finding.title })).getByRole("button", { name: "Delete" }));
    fireEvent.click(screen.getByRole("button", { name: "Delete Finding" }));
    expect((await screen.findByRole("alert")).textContent).toContain("Deletion outcome not confirmed");
    expect(await screen.findByText(finding.title)).toBeTruthy();
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(reads).toBe(2);
    expect(browserFetch.mock.calls.filter(([, init]) => init?.method === "DELETE")).toHaveLength(1);
  });

  it("combines target and status filters after returning to the first page", async () => {
    window.history.replaceState(null, "", "/dashboard/vulnerabilities?page=2");
    mockRequests((url) => {
      if (url.pathname === "/api/targets") return Response.json([{ id: target.id, name: target.name }]);
      if (url.pathname !== "/api/vulnerabilities") return;
      const status = url.searchParams.get("status") === "RESOLVED" ? "RESOLVED" : "OPEN";
      const page = Number(url.searchParams.get("page"));
      return Response.json({ items: [{ ...finding, status }], page, limit: 50, total: 51, totalPages: 2 });
    });
    const view = render(<VulnerabilitiesPage />);
    await screen.findByText(/1 records on page 2/);
    fireEvent.click(screen.getByRole("button", { name: "Previous page" }));
    view.rerender(<VulnerabilitiesPage />);
    await screen.findByText(/1 records on page 1/);
    fireEvent.change(screen.getByRole("combobox", { name: "Filter by monitored target" }), { target: { value: target.id } });
    view.rerender(<VulnerabilitiesPage />);
    fireEvent.change(screen.getByRole("combobox", { name: "Filter by vulnerability status" }), { target: { value: "RESOLVED" } });
    view.rerender(<VulnerabilitiesPage />);
    expect(await screen.findByRole("cell", { name: "RESOLVED" })).toBeTruthy();
    const [request] = browserFetch.mock.calls.at(-1)!;
    const params = new URL(request, window.location.origin).searchParams;
    expect(Object.fromEntries(params)).toMatchObject({ targetId: target.id, status: "RESOLVED", page: "1" });
  });

  it("opens remediation for a finding without opening its review drawer", async () => {
    mockRequests((url) => {
      if (url.pathname === "/api/targets") return Response.json([]);
      if (url.pathname === "/api/vulnerabilities") return findings([finding]);
    });
    render(<VulnerabilitiesPage />);
    fireEvent.click(await screen.findByRole("button", { name: "Remediation" }));
    const studio = screen.getByRole("dialog", { name: "Interactive Remediation Studio" });
    expect(within(studio).getAllByText(new RegExp(finding.title))[0]).toBeTruthy();
    expect(screen.queryByRole("dialog", { name: finding.title })).toBeNull();
    fireEvent.click(within(studio).getByRole("button", { name: "Close remediation studio" }));
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("keeps the search draft local and resets pagination when a trimmed search is committed", async () => {
    window.history.replaceState(null, "", "/dashboard/vulnerabilities?severity=LOW&status=OPEN");
    mockRequests((url) => {
      if (url.pathname === "/api/targets") return Response.json([]);
      if (url.pathname !== "/api/vulnerabilities") return;
      const page = Number(url.searchParams.get("page"));
      const searched = url.searchParams.has("q");
      expect(url.searchParams.get("severity")).toBe("LOW");
      expect(url.searchParams.get("status")).toBe("OPEN");
      return Response.json({ items: [finding], page, limit: 50, total: searched ? 1 : 51, totalPages: searched ? 1 : 2 });
    });
    const view = render(<VulnerabilitiesPage />);
    await screen.findByText(/1 records on page 1/);
    fireEvent.click(screen.getByRole("button", { name: "Next page" }));
    view.rerender(<VulnerabilitiesPage />);
    const summary = await screen.findByText(/1 records on page 2/);
    expect(document.activeElement).toBe(summary);
    expect(screen.getByRole<HTMLButtonElement>("button", { name: "Next page" }).disabled).toBe(true);
    const draft = screen.getByRole("textbox", { name: "Search vulnerabilities by CVE, title, or URL" });
    const before = browserFetch.mock.calls.length;
    fireEvent.change(draft, { target: { value: "  recorded issue  " } });
    expect(browserFetch).toHaveBeenCalledTimes(before);
    fireEvent.click(screen.getByRole("button", { name: "Search" }));
    view.rerender(<VulnerabilitiesPage />);
    await screen.findByText(/1 records on page 1/);
    expect(new URLSearchParams(window.location.search).get("q")).toBe("recorded issue");
    expect(new URLSearchParams(window.location.search).has("page")).toBe(false);
    expect(screen.getByRole<HTMLButtonElement>("button", { name: "Previous page" }).disabled).toBe(true);
    expect(screen.getByRole<HTMLButtonElement>("button", { name: "Next page" }).disabled).toBe(true);
  });

});

it("retries a missing report inventory and pages choices without changing the committed scope", async () => {
  let available = false;
  const next = { ...target, id: "next", name: "Other service" };
  mockRequests(url => {
    if (url.pathname === "/api/reports") return reportResponse({ workspaceId: "workspace-a", targetId: null });
    if (url.pathname === "/api/targets") {
      if (!available) return Promise.reject(new Error("Offline"));
      return url.searchParams.get("page") === "2" ? inventory([next], 2, 51) : inventory([target], 1, 51);
    }
  });
  render(<ReportsPage />);
  const retry = await screen.findByRole("button", { name: "Retry inventory" });
  available = true;
  fireEvent.click(retry);
  await screen.findByRole("option", { name: /Staging service/ });
  fireEvent.click(screen.getByRole("button", { name: "Next targets" }));
  await screen.findByRole("option", { name: /Other service/ });
  expect(screen.getByLabelText<HTMLSelectElement>("Report target scope").value).toBe("");
  fireEvent.click(screen.getByRole("button", { name: "Previous targets" }));
  await screen.findByRole("option", { name: /Staging service/ });
  expect(screen.queryByText(/Target inventory unavailable/)).toBeNull();
});
it("redirects an expired findings read without offering an export", async () => {
  const assign = observeNavigation();
  mockRequests(url => url.pathname === "/api/targets" ? Response.json([target]) : new Response(null, { status: 401 }));
  render(<VulnerabilitiesPage />);
  await waitFor(() => expect(assign).toHaveBeenCalledWith("/login"));
  expect(browserFetch.mock.calls.every(([, options]) => !options?.method || options.method === "GET")).toBe(true);
});
