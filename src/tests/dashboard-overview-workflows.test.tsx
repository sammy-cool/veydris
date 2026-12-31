// @vitest-environment jsdom

import { observeNavigation } from "./fixtures/observe-navigation";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { PostureMetricCard } from "@/components/dashboard/PostureMetricCard";
import DashboardOverviewPage from "@/app/dashboard/page";
import { useCurrentUser } from "@/hooks/useCurrentUser";
import type { DashboardStatsDto, ScanJobDto, TargetDto } from "@/types";
import { stubWorkspaceEventSource, stubWorkspaceFetch, workspaceSession as session } from "./fixtures/workspace-screen";

vi.mock("@/hooks/useCurrentUser", () => ({ useCurrentUser: vi.fn() }));
vi.mock("next/navigation", () => ({ useRouter: () => ({ push: vi.fn() }) }));

const date = "2026-12-01T00:00:00Z";
const checkout: TargetDto = {
  id: "checkout & staging", name: "Checkout staging", url: "https://checkout.example.test",
  environment: "staging", securityScore: 0, sslStatus: "Unassessed", createdAt: date, lastScannedAt: null,
};
const catalog: TargetDto = { ...checkout, id: "catalog", name: "Catalog staging", url: "https://catalog.example.test" };
const other: TargetDto = { ...checkout, id: "other", name: "Other workspace service" };
const sample: ScanJobDto = {
  id: "sample-1", targetId: checkout.id, targetName: "Checkout sample", profile: "OWASP_TOP_10",
  status: "SIMULATED", durationSec: 3, findingsCount: 0, logs: [], createdAt: date,
};
type OverviewRecords = DashboardStatsDto & { recentScans: ScanJobDto[] };
const baseStats: OverviewRecords = {
  totalTargets: 2, activeVulnerabilities: 0, criticalVulnerabilities: 0, highVulnerabilities: 0,
  mediumVulnerabilities: 0, lowVulnerabilities: 0, resolvedIssues: 0,
  securityPostureScore: null, unassessedTargets: 2, scopedTarget: null,
  severityBreakdown: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
  postureTrends: [], recentScans: [],
};

function overview(overrides: Partial<OverviewRecords> = {}) {
  return Response.json({ ...baseStats, ...overrides });
}

let network: ReturnType<typeof stubWorkspaceFetch> | undefined;
function requests(handler: Parameters<typeof stubWorkspaceFetch>[0]) {
  network = stubWorkspaceFetch(handler);
  return network;
}
function chooseScope(id: string) {
  fireEvent.change(screen.getByLabelText("Target Scope:"), { target: { value: id } });
}
function exportButton() {
  return screen.getByRole("button", { name: "Export selected scope" }) as HTMLButtonElement;
}

beforeEach(() => {
  vi.mocked(useCurrentUser).mockReturnValue(session);
  network = undefined;
  // JSDOM has no layout. Give the real responsive charts a measured box.
  vi.spyOn(Element.prototype, "getBoundingClientRect").mockReturnValue(new DOMRect(0, 0, 480, 240));
  vi.stubGlobal("ResizeObserver", class {
    observe() {}
    disconnect() {}
  });
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  network?.assertExpectedRequests();
});

describe("dashboard overview records", () => {
  it("waits for a resolved workspace before loading overview records", () => {
    vi.mocked(useCurrentUser).mockReturnValue({ ...session, loaded: false });
    const api = requests(() => undefined);
    const view = render(<DashboardOverviewPage />);
    expect(screen.getByRole("status").textContent).toContain("Loading workspace overview");
    vi.mocked(useCurrentUser).mockReturnValue({ ...session, workspaceId: undefined });
    view.rerender(<DashboardOverviewPage />);
    expect(screen.getByRole("alert").textContent).toContain("Workspace context unavailable");
    expect(api.fetch).not.toHaveBeenCalled();
  });

  it("shows an unavailable inventory without suggesting onboarding, then recovers a confirmed empty workspace", async () => {
    let available = false;
    requests((url) => {
      if (url.pathname === "/api/stats") return available ? overview({ totalTargets: 0 }) : new Response(null, { status: 503 });
      if (url.pathname === "/api/targets") return available ? Response.json([]) : new Response(null, { status: 503 });
    });
    render(<DashboardOverviewPage />);
    expect(screen.getByText("Loading selected scope…")).toBeTruthy();
    expect(await screen.findByText("Scan records unavailable for this scope.")).toBeTruthy();
    expect(screen.queryByRole("heading", { name: "Explore a Sample Security Scan" })).toBeNull();
    expect(exportButton().disabled).toBe(true);

    available = true;
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    fireEvent.click(await screen.findByText("Optional practice with sample findings"));
    expect(await screen.findByRole("heading", { name: "Explore a Sample Security Scan" })).toBeTruthy();
    expect(screen.getByText(/No scan records in this scope/)).toBeTruthy();
    expect(screen.queryByRole("alert")).toBeNull();
    expect(exportButton().disabled).toBe(false);
  });

  it("discards an older target response and retains the newer target in finding and report routes", async () => {
    const pending = Promise.withResolvers<Response>();
    const api = requests((url) => {
      if (url.pathname === "/api/targets") return Response.json([checkout, catalog]);
      if (url.pathname !== "/api/stats") return;
      const targetId = url.searchParams.get("targetId");
      if (targetId === checkout.id) return pending.promise;
      if (targetId === catalog.id) {
        return overview({
          scopedTarget: catalog, totalTargets: 1, activeVulnerabilities: 1, criticalVulnerabilities: 1,
          severityBreakdown: { ...baseStats.severityBreakdown, critical: 1 },
          recentScans: [{ ...sample, targetId: catalog.id, targetName: "Catalog history", status: "COMPLETED", findingsCount: 1 }],
        });
      }
      return overview();
    });
    render(<DashboardOverviewPage />);
    await screen.findByRole("option", { name: /Checkout staging/ });
    chooseScope(checkout.id);
    const oldRequest = api.fetch.mock.calls.find(([path]) => path.includes("checkout%20%26%20staging"));
    expect(oldRequest?.[1]?.signal?.aborted).toBe(false);
    expect(exportButton().disabled).toBe(true);

    chooseScope(catalog.id);
    const triage = await screen.findByRole("link", { name: "Triage Criticals (1)" });
    expect(triage.getAttribute("href")).toBe("/dashboard/vulnerabilities?severity=CRITICAL&targetId=catalog");
    expect(screen.getByRole("link", { name: "Triage Findings" }).getAttribute("href")).toBe("/dashboard/vulnerabilities?targetId=catalog");
    expect(oldRequest?.[1]?.signal?.aborted).toBe(true);
    await act(async () => pending.resolve(overview({ scopedTarget: checkout, recentScans: [sample] })));
    expect(screen.queryByText("Checkout sample")).toBeNull();
    expect(screen.getByRole("cell", { name: "Catalog history" })).toBeTruthy();
    expect(exportButton().disabled).toBe(false);
  });

  it("keeps an in-flight export from downloading after the selected target changes", async () => {
    const firstExport = Promise.withResolvers<Response>();
    const create = vi.fn<(_blob: Blob) => string>(() => "blob:scope-report");
    const revoke = vi.fn();
    vi.stubGlobal("URL", class extends URL {
      static override readonly createObjectURL = create;
      static override readonly revokeObjectURL = revoke;
    });
    const download = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    const api = requests((url) => {
      if (url.pathname === "/api/targets") return Response.json([checkout, catalog]);
      if (url.pathname === "/api/stats") {
        const selected = [checkout, catalog].find(item => item.id === url.searchParams.get("targetId"));
        return overview({ scopedTarget: selected ?? null });
      }
      if (url.pathname === "/api/reports") {
        return url.searchParams.get("targetId") === checkout.id ? firstExport.promise
          : new Response("<h1>Catalog record review</h1>", { headers: { "Content-Type": "text/html" } });
      }
    });
    render(<DashboardOverviewPage />);
    await screen.findByRole("option", { name: /Checkout staging/ });
    chooseScope(checkout.id);
    await waitFor(() => expect(exportButton().disabled).toBe(false));
    fireEvent.click(exportButton());
    chooseScope(catalog.id);

    await act(async () => firstExport.resolve(new Response("<h1>Checkout record review</h1>")));
    expect(await screen.findByText(/Scope changed during export/)).toBeTruthy();
    expect(create).not.toHaveBeenCalled();
    await waitFor(() => expect(exportButton().disabled).toBe(false));
    fireEvent.click(exportButton());
    await waitFor(() => expect(download).toHaveBeenCalledOnce());
    expect(await create.mock.calls[0][0].text()).toBe("<h1>Catalog record review</h1>");
    expect(revoke).toHaveBeenCalledWith("blob:scope-report");
    expect(screen.queryByText(/Scope changed during export/)).toBeNull();
    expect(api.fetch.mock.calls.filter(([url]) => url.startsWith("/api/reports")).map(([url]) => url)).toEqual([
      "/api/reports?format=html&targetId=checkout%20%26%20staging", "/api/reports?format=html&targetId=catalog",
    ]);
  });

  it("clears old overview records and blocks a pending export on workspace change", async () => {
    const pendingExport = Promise.withResolvers<Response>();
    const nextStats = Promise.withResolvers<Response>();
    const create = vi.fn(() => "blob:old-workspace");
    vi.stubGlobal("URL", class extends URL {
      static override readonly createObjectURL = create;
      static override readonly revokeObjectURL = vi.fn();
    });
    const connections = stubWorkspaceEventSource();
    let switched = false;
    const api = requests((url) => {
      if (url.pathname === "/api/targets") return Response.json(switched ? [other] : [checkout]);
      if (url.pathname === "/api/stats") return switched ? nextStats.promise : overview({ recentScans: [sample] });
      if (url.pathname === "/api/reports") return pendingExport.promise;
    });
    const download = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    const view = render(<DashboardOverviewPage />);
    await screen.findByRole("cell", { name: "Checkout sample" });
    fireEvent.click(exportButton());
    const signal = api.fetch.mock.calls.find(([url]) => url.startsWith("/api/reports"))?.[1]?.signal;

    switched = true;
    vi.mocked(useCurrentUser).mockReturnValue({ ...session, workspaceId: "workspace-b", workspaceName: "Other workspace" });
    view.rerender(<DashboardOverviewPage />);
    expect(screen.queryByRole("cell", { name: "Checkout sample" })).toBeNull();
    expect(signal?.aborted).toBe(true);
    expect(connections[0].close).toHaveBeenCalledOnce();

    await act(async () => {
      pendingExport.resolve(new Response("<h1>Old workspace</h1>"));
      nextStats.resolve(overview({ totalTargets: 1 }));
    });
    expect(await screen.findByRole("option", { name: /Other workspace service/ })).toBeTruthy();
    expect(create).not.toHaveBeenCalled();
    expect(download).not.toHaveBeenCalled();
  });
});

describe("overview simulation controls", () => {
  it("keeps the quick simulation form usable after a rejected request and refreshes confirmed sample history", async () => {
    let completed = false;
    let allowed = false;
    const api = requests((url, init) => {
      if (url.pathname === "/api/targets") return Response.json(completed ? [checkout] : []);
      if (url.pathname === "/api/stats") return overview({ totalTargets: completed ? 1 : 0, recentScans: completed ? [sample] : [] });
      if (url.pathname === "/api/scans" && init.method === "POST") {
        if (!allowed) return Response.json({ error: "Simulation is temporarily unavailable." }, { status: 503 });
        completed = true;
        return Response.json(sample, { status: 201 });
      }
    });
    render(<DashboardOverviewPage />);
    fireEvent.click(await screen.findByText("Optional practice with sample findings"));
    const target = await screen.findByLabelText("Target URL for sample simulation") as HTMLInputElement;
    fireEvent.change(target, { target: { value: checkout.url } });
    fireEvent.click(screen.getByRole("button", { name: "Run simulation" }));
    expect((await screen.findByRole("alert")).textContent).toBe("Simulation is temporarily unavailable.");
    expect(target.value).toBe(checkout.url);

    allowed = true;
    fireEvent.click(screen.getByRole("button", { name: "Run simulation" }));
    expect(await screen.findByRole("cell", { name: "Checkout sample" })).toBeTruthy();
    expect(screen.getByRole("cell", { name: "Sample only" })).toBeTruthy();
    expect(screen.queryByRole("link", { name: "Triage Findings" })).toBeNull();
    expect(api.writes()).toEqual(Array.from({ length: 2 }, () => ({
      url: "/api/scans?wait=true", method: "POST",
      body: { targetUrl: checkout.url, profile: "OWASP_TOP_10", mockMode: true },
    })));
  });

  it("blocks a removed target in an open modal and accepts a newly selected target for simulation", async () => {
    const connections = stubWorkspaceEventSource();
    let changed = false;
    const api = requests((url, init) => {
      if (url.pathname === "/api/targets") return Response.json(changed ? [catalog] : [checkout, catalog]);
      if (url.pathname === "/api/stats") return overview();
      if (url.pathname === "/api/scans" && init.method === "POST") return Response.json(sample, { status: 201 });
    });
    render(<DashboardOverviewPage />);
    await screen.findByRole("option", { name: /Checkout staging/ });
    fireEvent.click(screen.getByRole("button", { name: "New Scan" }));
    const dialog = within(screen.getByRole("dialog", { name: "Run security simulation" }));
    fireEvent.change(dialog.getByLabelText("Monitored Target"), { target: { value: checkout.id } });
    changed = true;
    act(() => connections[0].emit("target_updated", { type: "TARGET_UPDATED" }));
    expect(await dialog.findByRole("option", { name: "Selected target unavailable" })).toBeTruthy();
    fireEvent.click(dialog.getByRole("button", { name: "Start simulation" }));
    expect((await dialog.findByRole("alert")).textContent).toContain("The selected target is no longer available.");
    expect(api.writes()).toEqual([]);

    fireEvent.change(dialog.getByLabelText("Monitored Target"), { target: { value: catalog.id } });
    fireEvent.click(dialog.getByRole("button", { name: /SSL \/ TLS Audit/ }));
    fireEvent.click(dialog.getByRole("button", { name: "Start simulation" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(api.writes()).toEqual([{
      url: "/api/scans", method: "POST", body: { targetId: catalog.id, profile: "SSL_AUDIT", mockMode: true },
    }]);
  });

  it("makes empty-workspace guidance read-only for an auditor", async () => {
    vi.mocked(useCurrentUser).mockReturnValue({ ...session, role: "AUDITOR" });
    const api = requests((url) => {
      if (url.pathname === "/api/targets") return Response.json([]);
      if (url.pathname === "/api/stats") return overview({ totalTargets: 0 });
    });
    render(<DashboardOverviewPage />);
    expect(await screen.findByText(/Read-only AUDITOR access/)).toBeTruthy();
    expect(screen.queryByLabelText("Target URL for sample simulation")).toBeNull();
    expect(screen.queryByRole("button", { name: "New Scan" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Run simulation" })).toBeNull();
    expect(api.writes()).toEqual([]);
  });
});

it("does not decode data from an overview read invalidated by a scope change", async () => {
  const pending = Promise.withResolvers<Response>();
  const old = overview({ scopedTarget: checkout });
  const decode = vi.spyOn(old, "json");
  const api = requests(url => {
    if (url.pathname === "/api/targets") return Response.json([checkout, catalog]);
    if (url.pathname !== "/api/stats") return;
    if (url.searchParams.get("targetId") === checkout.id) return pending.promise;
    return overview({ scopedTarget: url.searchParams.has("targetId") ? catalog : null });
  });
  render(<DashboardOverviewPage />);
  await screen.findByRole("option", { name: /Checkout staging/ });
  chooseScope(checkout.id);
  const oldSignal = api.fetch.mock.calls.find(([path]) => path.includes("checkout%20"))?.[1]?.signal;
  chooseScope(catalog.id);
  await act(() => pending.resolve(old));
  expect(oldSignal?.aborted).toBe(true);
  expect(decode).not.toHaveBeenCalled();
  expect(screen.getByLabelText<HTMLSelectElement>("Target Scope:").value).toBe(catalog.id);
});

it("distinguishes an unavailable overview read from a workspace with no records and supports retry", async () => {
  let unavailable = true;
  const api = requests(url => {
    if (url.pathname === "/api/targets") return Response.json([catalog]);
    if (url.pathname === "/api/stats") {
      return unavailable ? Promise.reject(new Error("Fixture service disconnected")) : overview();
    }
  });
  render(<DashboardOverviewPage />);
  expect(await screen.findByText("Network error while loading workspace records.")).toBeTruthy();
  expect(exportButton().disabled).toBe(true);
  expect(screen.queryByRole("heading", { name: "Explore a Sample Security Scan" })).toBeNull();
  unavailable = false;
  fireEvent.click(screen.getByRole("button", { name: "Retry" }));
  await waitFor(() => expect(exportButton().disabled).toBe(false));
  expect(screen.queryByText("Network error while loading workspace records.")).toBeNull();
  expect(api.writes()).toEqual([]);
});

it.each([
  [() => Response.json({ error: "Fixture export was refused." }, { status: 409 }), "Fixture export was refused."],
  [() => Promise.reject(new Error("Fixture export disconnected.")), "Fixture export disconnected."],
] as const)("keeps the export button available after a failed read", async (outcome, message) => {
  const api = requests(url => {
    if (url.pathname === "/api/targets") return Response.json([catalog]);
    if (url.pathname === "/api/stats") return overview();
    if (url.pathname === "/api/reports") return outcome();
  });
  const download = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
  render(<DashboardOverviewPage />);
  await waitFor(() => expect(exportButton().disabled).toBe(false));
  fireEvent.click(exportButton());
  expect(await screen.findByText(message)).toBeTruthy();
  expect(download).not.toHaveBeenCalled();
  expect(exportButton().disabled).toBe(false);
  expect(api.fetch.mock.calls.filter(([path]) => path.startsWith("/api/reports"))).toHaveLength(1);
});

describe("finding-derived grades", () => {
  it.each([[90, "A"], [89, "B"], [80, "B"], [79, "C"], [70, "C"], [69, "D"], [60, "D"], [59, "F"], [0, "F"]] as const)(
    "shows a scoped grade for a complete assessment at %i", (score, grade) => {
      render(<PostureMetricCard stats={{ ...baseStats, securityPostureScore: score, unassessedTargets: 0 }} scopeLabel="Checkout" />);
      expect(screen.getByText("Grade " + grade + " • Recorded findings • Checkout")).toBeTruthy();
      expect(screen.getByText(String(score))).toBeTruthy();
    },
  );

  it.each([
    { totalTargets: 0, unassessedTargets: 0, securityPostureScore: 100 },
    { unassessedTargets: 1, securityPostureScore: 100 },
    { unassessedTargets: undefined, securityPostureScore: 100 },
    { unassessedTargets: 0, securityPostureScore: -1 },
    { unassessedTargets: 0, securityPostureScore: 101 },
    { unassessedTargets: 0, securityPostureScore: Number.NaN },
  ])("suppresses a grade when records cannot support it (%j)", (stats) => {
    render(<PostureMetricCard stats={{ ...baseStats, ...stats }} />);
    expect(screen.getByText("Assessment incomplete")).toBeTruthy();
    expect(screen.queryByText(/Grade [A-F]/)).toBeNull();
  });
});

it.each([
  ["NOT_CONFIGURED", null, "Incomplete gate records"],
  ["FAILED", null, "FAILED (incomplete gate records)"],
  ["FAILED", 0, "FAILED (0% recorded pass rate)"],
  ["PASSED", 100, "PASSED (100% recorded pass rate)"],
] as const)("distinguishes %s gate records with a pass rate of %s", async (status, rate, label) => {
  requests(url => {
    if (url.pathname === "/api/targets") return Response.json([checkout, catalog]);
    if (url.pathname === "/api/stats") return overview({ codeQuality: {
      totalAudits: 2, passedGates: rate === 100 ? 2 : 0, failedGates: rate === 0 ? 2 : 0,
      qualityGatePassRate: rate, totalLinesOfCode: 360, totalTechnicalDebtMinutes: 120,
      totalVulnerabilities: 0, totalBugs: 0, totalSmells: 0, totalHotspots: 0, overallGateStatus: status,
    } });
  });
  render(<DashboardOverviewPage />);
  expect(await screen.findByText(label)).toBeTruthy();
  expect(screen.getByText("360 LOC")).toBeTruthy();
  expect(screen.getByText("2 analyses")).toBeTruthy();
});

it("redirects an expired overview session without presenting empty stats", async () => {
  const assign = observeNavigation();
  requests(() => new Response(null, { status: 401 }));
  render(<DashboardOverviewPage />);
  await waitFor(() => expect(assign).toHaveBeenCalledWith("/login"));
  expect(screen.queryByText("No recorded gate evidence")).toBeNull();
  expect(screen.getByRole("link", { name: "Sign in again" }).getAttribute("href")).toBe("/login");
});

it("hides the previous inventory and export controls when the target read expires on scope change", async () => {
  const assign = observeNavigation();
  let expired = false;
  requests(url => {
    if (url.pathname === "/api/targets") return expired ? new Response(null, { status: 401 }) : Response.json([checkout, catalog]);
    if (url.pathname === "/api/stats") return overview({ scopedTarget: expired ? checkout : null });
  });
  render(<DashboardOverviewPage />);
  await screen.findByRole("option", { name: /Checkout staging/ });
  expect(exportButton()).toBeTruthy();
  expired = true;
  chooseScope(checkout.id);
  await screen.findByRole("link", { name: "Sign in again" });
  expect(assign).toHaveBeenCalledWith("/login");
  expect(screen.queryByRole("option", { name: /Checkout staging/ })).toBeNull();
  expect(screen.queryByRole("button", { name: "Export selected scope" })).toBeNull();
});
