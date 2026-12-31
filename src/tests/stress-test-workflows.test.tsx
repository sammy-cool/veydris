// @vitest-environment jsdom

import { observeNavigation } from "./fixtures/observe-navigation";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import StressTestPage from "@/app/dashboard/stress-test/page";
import { useCurrentUser } from "@/hooks/useCurrentUser";
import type { StressTestResult } from "@/lib/stress/types";
import { captureWorkspaceDownload, stubWorkspaceFetch, workspaceSession as session } from "./fixtures/workspace-screen";

const navigation = vi.hoisted(() => ({ useSearchParams: vi.fn<() => URLSearchParams>() }));
vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: vi.fn() }),
  useSearchParams: navigation.useSearchParams,
}));
vi.mock("@/hooks/useCurrentUser", () => ({ useCurrentUser: vi.fn() }));

const target = { id: "catalog", name: "Catalog staging", url: "https://catalog.example.test/health" };
const targetLabel = "https://storefront.example.test/health";
const modelResult: StressTestResult = {
  id: "model-fixture-a00001", targetUrl: targetLabel, evidenceMode: "MODELLED", concurrency: 25,
  durationMs: 5000, totalRequests: 200, rps: 40,
  latency: { min: 5, avg: 12, p50: 11, p90: 15, p95: 19, p99: 25, max: 27 },
  statusCodes: { success2xx: 198, wafMitigated403: 0, throttled429: 2, clientError4xx: 0, serverError5xx: 0, timeouts: 0 },
  evaluatedAt: "2026-12-01T00:00:00Z", rateLimitEnforced: false,
  timeline: [{ second: 1, rps: 38, p95Latency: 19 }, { second: 2, rps: 42, p95Latency: 18 }],
};

let network: ReturnType<typeof stubWorkspaceFetch> | undefined;
function requests(handler?: Parameters<typeof stubWorkspaceFetch>[0]) {
  network = stubWorkspaceFetch((url, init) => {
    const response = handler?.(url, init);
    if (response) return response;
    if (url.pathname === "/api/targets" && !init.method) return Response.json([target]);
  });
  return network;
}

function openModel() {
  const summary = screen.getByText("Optional: offline threat-model demonstration");
  const details = summary.closest("details");
  expect(details?.open).toBe(false);
  fireEvent.click(summary);
  expect(details?.open).toBe(true);
}

function runButton() {
  return screen.getByRole<HTMLButtonElement>("button", { name: "Run offline model" });
}

function reportButton() {
  return screen.getByRole("button", { name: "Download model report (.md)" });
}

beforeEach(() => {
  vi.mocked(useCurrentUser).mockReturnValue(session);
  navigation.useSearchParams.mockReturnValue(new URLSearchParams({ targetUrl: targetLabel }));
  vi.spyOn(Element.prototype, "getBoundingClientRect").mockReturnValue(new DOMRect(0, 0, 480, 240));
  vi.stubGlobal("ResizeObserver", class {
    observe() {}
    disconnect() {}
  });
  network = undefined;
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  network?.assertExpectedRequests();
});

describe("Stress Test workspace and offline model results", () => {
  it("waits for a resolved workspace before loading target inventory", () => {
    const api = requests();
    vi.mocked(useCurrentUser).mockReturnValue({ ...session, loaded: false });
    const view = render(<StressTestPage />);
    expect(screen.getByRole("status").textContent).toContain("Performance workspace unavailable");
    vi.mocked(useCurrentUser).mockReturnValue({ ...session, workspaceId: undefined });
    view.rerender(<StressTestPage />);
    expect(screen.queryByText("Launch readiness planner")).toBeNull();
    expect(api.fetch).not.toHaveBeenCalled();
  });

  it("keeps readiness planning available to auditors and disables offline model submissions", async () => {
    vi.mocked(useCurrentUser).mockReturnValue({ ...session, role: "AUDITOR" });
    const api = requests();
    render(<StressTestPage />);
    expect(screen.getByText("Launch readiness planner")).toBeTruthy();
    expect(screen.getByRole("region", { name: "Demand assumptions" })).toBeTruthy();
    openModel();
    await screen.findByRole("option", { name: /Catalog staging/ });
    expect(runButton().disabled).toBe(true);
    fireEvent.click(runButton());
    expect(api.writes()).toEqual([]);
  });

  it("keeps the linked label while inventory loads and exports the modelled evidence separately", async () => {
    const pending = Promise.withResolvers<Response>();
    const api = requests((url, init) => {
      if (url.pathname === "/api/targets") return pending.promise;
      if (url.pathname === "/api/stress-test" && init.method === "POST") return Response.json(modelResult);
    });
    const { create, revoke, filenames } = captureWorkspaceDownload();
    render(<StressTestPage />);
    openModel();
    const label = screen.getByPlaceholderText<HTMLInputElement>("https://api.domain.com/v1");
    expect(label.value).toBe(targetLabel);
    await act(async () => pending.resolve(Response.json([target])));
    expect(screen.getByRole<HTMLSelectElement>("combobox", { name: "Target Endpoint" }).value).toBe("CUSTOM");
    expect(label.value).toBe(targetLabel);
    fireEvent.click(runButton());
    await screen.findByRole("button", { name: "Download model report (.md)" });
    expect(api.writes()).toEqual([{
      method: "POST", url: "/api/stress-test", body: expect.objectContaining({ targetUrl: targetLabel, mockMode: true }),
    }]);
    expect(screen.getByText(/Illustrative offline simulation/).textContent).toContain("no HTTP requests are sent");
    const measured = within(screen.getByRole("region", { name: "Measured observations" }));
    expect(measured.getByRole<HTMLInputElement>("spinbutton", { name: /Reported P95/ }).value).toBe("");
    expect(measured.getByRole<HTMLInputElement>("spinbutton", { name: /Completed request attempts/ }).value).toBe("");
    expect(screen.queryByRole("button", { name: "Export observation and decision (JSON)" })).toBeNull();

    fireEvent.click(reportButton());
    expect(filenames[0]).toMatch(/^veydris-resilience-dossier-\d+\.md$/);
    const [blob] = create.mock.calls[0];
    const report = await blob.text();
    expect(report).toContain("Illustrative offline model; no requests were sent to the target.");
    expect(report).toContain(`**Target label:** "${targetLabel}"`);
    expect(report).toContain("| P95 | 19 |");
    expect(revoke).toHaveBeenCalledWith("blob:fixture-export");
  });

  it("selects the first saved target and preserves a custom label across selector changes", async () => {
    navigation.useSearchParams.mockReturnValue(new URLSearchParams());
    const api = requests();
    render(<StressTestPage />);
    openModel();
    const selector = screen.getByRole<HTMLSelectElement>("combobox", { name: "Target Endpoint" });
    await screen.findByRole("option", { name: /Catalog staging/ });
    expect(selector.value).toBe(target.url);
    fireEvent.change(selector, { target: { value: "CUSTOM" } });
    fireEvent.change(screen.getByPlaceholderText("https://api.domain.com/v1"), { target: { value: targetLabel } });
    fireEvent.change(selector, { target: { value: target.url } });
    expect(screen.queryByDisplayValue(targetLabel)).toBeNull();
    fireEvent.change(selector, { target: { value: "CUSTOM" } });
    expect(screen.getByDisplayValue(targetLabel)).toBeTruthy();
    expect(api.writes()).toEqual([]);
  });

  it("keeps the linked label usable after an inventory error and reports an offline request failure", async () => {
    navigation.useSearchParams.mockReturnValue(new URLSearchParams({ url: targetLabel }));
    const api = requests((url, init) => {
      if (url.pathname === "/api/targets") return new Response(null, { status: 503 });
      if (url.pathname === "/api/stress-test" && init.method === "POST") {
        return Promise.reject(new Error("Model unavailable offline."));
      }
    });
    render(<StressTestPage />);
    openModel();
    await screen.findByText("Failed to load targets (HTTP 503).");
    expect(screen.getByDisplayValue(targetLabel)).toBeTruthy();
    fireEvent.click(runButton());
    await screen.findByText("Model unavailable offline.");
    expect(runButton().disabled).toBe(false);
    expect(screen.queryByText("Failed to load targets (HTTP 503).")).toBeNull();
    expect(api.writes()[0].body).toMatchObject({ targetUrl: targetLabel, mockMode: true });
  });

  it("removes a previous result after invalid JSON and recovers on retry", async () => {
    let response = () => Response.json(modelResult);
    requests((url, init) => {
      if (url.pathname === "/api/stress-test" && init.method === "POST") return response();
    });
    render(<StressTestPage />);
    openModel();
    await screen.findByRole("option", { name: /Catalog staging/ });
    fireEvent.click(runButton());
    await screen.findByRole("button", { name: "Download model report (.md)" });

    response = () => new Response("invalid JSON", { status: 200 });
    fireEvent.click(runButton());
    expect(await screen.findByText("Invalid response format received from stress simulation engine.")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Download model report (.md)" })).toBeNull();

    response = () => Response.json({ error: "Model service temporarily unavailable." }, { status: 503 });
    fireEvent.click(runButton());
    expect(await screen.findByText("Model service temporarily unavailable.")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Dismiss" }));
    expect(screen.queryByText("Model service temporarily unavailable.")).toBeNull();

    response = () => Response.json(modelResult);
    fireEvent.click(runButton());
    expect(await screen.findByRole("button", { name: "Download model report (.md)" })).toBeTruthy();
  });

  it("sends the selected model baseline only while it is active", async () => {
    const api = requests((url, init) => {
      if (url.pathname === "/api/stress-test" && init.method === "POST") return Response.json(modelResult);
    });
    render(<StressTestPage />);
    openModel();
    await screen.findByRole("option", { name: /Catalog staging/ });
    fireEvent.click(runButton());
    const setBaseline = await screen.findByRole("button", { name: "Set as Baseline (Run A)" });
    fireEvent.click(setBaseline);
    expect(screen.getByText(/Baseline Active/)).toBeTruthy();
    fireEvent.click(runButton());
    await waitFor(() => expect(runButton().disabled).toBe(false));
    fireEvent.click(screen.getByRole("button", { name: "Clear Baseline" }));
    fireEvent.click(runButton());
    await waitFor(() => expect(runButton().disabled).toBe(false));
    expect(api.writes().map(({ body }) => body.baselineResult)).toEqual([undefined, modelResult, undefined]);
  });

  it("aborts a pending model request and clears its baseline when workspaces change", async () => {
    const pending = Promise.withResolvers<Response>();
    let mode: "initial" | "pending" = "initial";
    const api = requests((url, init) => {
      if (url.pathname === "/api/stress-test" && init.method === "POST") {
        return mode === "initial" ? Response.json(modelResult) : pending.promise;
      }
    });
    const view = render(<StressTestPage />);
    openModel();
    await screen.findByRole("option", { name: /Catalog staging/ });
    fireEvent.click(runButton());
    fireEvent.click(await screen.findByRole("button", { name: "Set as Baseline (Run A)" }));
    mode = "pending";
    fireEvent.click(runButton());
    const lastWrite = api.fetch.mock.calls.filter(([, init]) => init?.method === "POST").at(-1)?.[1];
    vi.mocked(useCurrentUser).mockReturnValue({ ...session, workspaceId: "workspace-b" });
    view.rerender(<StressTestPage />);
    openModel();
    await screen.findByRole("option", { name: /Catalog staging/ });
    await act(async () => pending.resolve(Response.json(modelResult)));
    expect(lastWrite?.signal?.aborted).toBe(true);
    expect(screen.queryByText(/Baseline Active/)).toBeNull();
    expect(screen.queryByRole("button", { name: "Download model report (.md)" })).toBeNull();
    expect(runButton().disabled).toBe(false);
  });
});

it("uses the selected worker count, window and traffic pattern for a single offline request", async () => {
  const pending = Promise.withResolvers<Response>();
  const api = requests((url, init) => {
    if (url.pathname === "/api/stress-test" && init.method === "POST") return pending.promise;
  });
  render(<StressTestPage />);
  openModel();
  await screen.findByRole("option", { name: /Catalog staging/ });
  fireEvent.change(screen.getByRole("slider", { name: /Concurrency Workers/ }), { target: { value: "35" } });
  fireEvent.click(screen.getByRole("button", { name: "10s" }));
  fireEvent.click(screen.getByRole("button", { name: /Staircase Ramp-Up/ }));
  const form = runButton().closest("form")!;
  fireEvent.submit(form);
  fireEvent.submit(form);
  await act(() => pending.resolve(Response.json(modelResult)));
  expect(api.writes()).toEqual([{
    url: "/api/stress-test", method: "POST",
    body: expect.objectContaining({ concurrency: 35, durationSec: 10, trafficPattern: "STEP_RAMP_UP", mockMode: true }),
  }]);
  expect(screen.getByRole("button", { name: "Download model report (.md)" })).toBeTruthy();
});

it("blocks form submissions outside an operator session even when the form is submitted directly", async () => {
  vi.mocked(useCurrentUser).mockReturnValue({ ...session, role: "AUDITOR" });
  const api = requests((url, init) => {
    if (url.pathname === "/api/stress-test" && init.method === "POST") return Response.json(modelResult);
  });
  render(<StressTestPage />);
  openModel();
  await screen.findByRole("option", { name: /Catalog staging/ });
  await act(async () => fireEvent.submit(runButton().closest("form")!));
  expect(api.writes()).toEqual([]);
  expect(screen.queryByRole("button", { name: "Download model report (.md)" })).toBeNull();
});

it("requires a nonblank offline model label and leaves the form usable after rejection", async () => {
  const api = requests();
  render(<StressTestPage />);
  openModel();
  await screen.findByRole("option", { name: /Catalog staging/ });
  fireEvent.change(screen.getByPlaceholderText("https://api.domain.com/v1"), { target: { value: "" } });
  fireEvent.submit(runButton().closest("form")!);
  expect(await screen.findByText("Target URL is required to execute traffic simulation.")).toBeTruthy();
  expect(runButton().disabled).toBe(false);
  expect(api.writes()).toEqual([]);
});

it.each([
  { evidenceMode: "LEGACY_MIXED" },
  { timeline: null },
  { latency: { p95: null } },
])("rejects unusable offline evidence without exporting it (%j)", async (override) => {
  let valid = false;
  const api = requests((url, init) => {
    if (url.pathname === "/api/stress-test" && init.method === "POST") {
      return Response.json(valid ? modelResult : { ...modelResult, ...override });
    }
  });
  render(<StressTestPage />);
  openModel();
  await screen.findByRole("option", { name: /Catalog staging/ });
  fireEvent.click(runButton());
  expect(await screen.findByText("Invalid response format received from stress simulation engine.")).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Download model report (.md)" })).toBeNull();
  valid = true;
  fireEvent.click(runButton());
  expect(await screen.findByRole("button", { name: "Download model report (.md)" })).toBeTruthy();
  expect(api.writes().every(({ body }) => body.mockMode === true)).toBe(true);
  expect(api.writes()).toHaveLength(2);
});

it.each(["Clear Baseline", "Reset Baseline"])("clears the visible comparison via %s", async (action) => {
  const candidate = { ...modelResult, id: "candidate-fixture" };
  const comparison = {
    baselineRunId: modelResult.id, canaryRunId: candidate.id,
    baselineTargetUrl: modelResult.targetUrl, canaryTargetUrl: candidate.targetUrl,
    rpsDelta: 0, rpsDeltaPct: 0, p95DeltaMs: 0, p95DeltaPct: 0,
    errorRateDeltaPct: 0, gradeBefore: "A", gradeAfter: "A",
    verdict: "NEUTRAL_STABLE", summary: "Offline fixture comparison.",
  };
  let candidateRequested = false;
  const api = requests((url, init) => {
    if (url.pathname !== "/api/stress-test" || init.method !== "POST") return;
    return Response.json(candidateRequested ? { ...candidate, canaryComparison: comparison } : modelResult);
  });
  render(<StressTestPage />);
  openModel();
  await screen.findByRole("option", { name: /Catalog staging/ });
  fireEvent.click(runButton());
  fireEvent.click(await screen.findByRole("button", { name: "Set as Baseline (Run A)" }));
  candidateRequested = true;
  fireEvent.click(runButton());
  await screen.findByText("Canary A/B Benchmark & Regression Analysis");
  fireEvent.click(screen.getByRole("button", { name: action }));
  expect(screen.queryByText("Canary A/B Benchmark & Regression Analysis")).toBeNull();
  expect(screen.queryByText(/Baseline Active/)).toBeNull();
  expect(api.writes()).toHaveLength(2);
});

it.each([
  [1, 0, false, "Modelled 403 outcome"],
  [0, 1, false, "Modelled 429 outcome"],
  [0, 0, true, "No modelled limiting signal"],
] as const)("reports observed model status counts independently of configured limits", async (wafMitigated403, throttled429, rateLimitEnforced, label) => {
  const api = requests((url, init) => {
    if (url.pathname === "/api/stress-test" && init.method === "POST") {
      return Response.json({ ...modelResult, rateLimitEnforced,
        statusCodes: { ...modelResult.statusCodes, wafMitigated403, throttled429 } });
    }
  });
  render(<StressTestPage />);
  openModel();
  await screen.findByRole("option", { name: /Catalog staging/ });
  fireEvent.click(runButton());
  expect(await screen.findByText(label)).toBeTruthy();
  expect(api.writes()).toHaveLength(1);
  expect(api.writes()[0].body.mockMode).toBe(true);
});

it.each(["inventory", "preview"])("returns to login if the session expires during %s", async (stage) => {
  const assign = observeNavigation();
  const api = requests((url, init) => {
    if (stage === "inventory" || init.method === "POST") return new Response(null, { status: 401 });
  });
  render(<StressTestPage />);
  openModel();
  if (stage === "preview") {
    await screen.findByRole("option", { name: /Catalog staging/ });
    fireEvent.click(runButton());
  }
  await waitFor(() => expect(assign).toHaveBeenCalledWith("/login"));
  expect(api.writes()).toHaveLength(stage === "preview" ? 1 : 0);
  expect(screen.queryByText(/Baseline Active/)).toBeNull();
});
