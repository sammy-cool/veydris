// @vitest-environment jsdom

import { observeNavigation } from "./fixtures/observe-navigation";
import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import ScansPage from "@/app/dashboard/scans/page";
import { useCurrentUser } from "@/hooks/useCurrentUser";
import type { ScanStreamEvent } from "@/components/scans/readScanStream";
import type { ScanJobDto, TargetDto } from "@/types";
import { stubWorkspaceEventSource, stubWorkspaceFetch, workspaceSession as session } from "./fixtures/workspace-screen";

vi.mock("@/hooks/useCurrentUser", () => ({ useCurrentUser: vi.fn() }));
vi.mock("next/navigation", () => ({ useRouter: () => ({ push: vi.fn() }) }));

const date = "2026-12-01T00:00:00Z";
const target: TargetDto = {
  id: "asset & staging", name: "Staging service", url: "https://staging.example.test",
  environment: "staging", securityScore: 0, sslStatus: "Unassessed", lastScannedAt: null, createdAt: date,
};
const saved: ScanJobDto = {
  id: "saved-record", targetId: target.id, targetName: "Historical service",
  profile: "FAST_RECON", status: "COMPLETED", findingsCount: 2, durationSec: 90,
  logs: ["Recorded audit completed"], createdAt: date,
};
const simulated: ScanJobDto = {
  id: "simulation-record", targetId: target.id, targetName: "Recorded simulation",
  profile: "SSL_AUDIT", status: "SIMULATED", findingsCount: 0, durationSec: 10,
  logs: ["Sample simulation completed"], createdAt: date,
};

let network: ReturnType<typeof stubWorkspaceFetch> | undefined;
function requests(handler: Parameters<typeof stubWorkspaceFetch>[0]) {
  network = stubWorkspaceFetch(handler);
  return network;
}
function openSimulation() {
  fireEvent.click(screen.getByRole("button", { name: "New Scan" }));
  return within(screen.getByRole("dialog", { name: "Run security simulation" }));
}
function table() {
  return within(screen.getByRole("table"));
}
function frame(event: ScanStreamEvent) {
  return `data: ${JSON.stringify(event)}\n\n`;
}

function fixtureStream() {
  let writer!: ReadableStreamDefaultController<Uint8Array>;
  const cancel = vi.fn();
  const body = new ReadableStream<Uint8Array>({
    start(controller) { writer = controller; },
    cancel,
  });
  const encoder = new TextEncoder();
  return {
    body,
    response: new Response(body, { headers: { "Content-Type": "text/event-stream" } }),
    text(chunk: string) { writer.enqueue(encoder.encode(chunk)); },
    close() { writer.close(); },
    cancel,
  };
}

beforeEach(() => {
  vi.mocked(useCurrentUser).mockReturnValue(session);
  network = undefined;
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  network?.assertExpectedRequests();
});

describe("recorded scan history", () => {
  it("waits for a resolved workspace before reading scan history", () => {
    vi.mocked(useCurrentUser).mockReturnValue({ ...session, loaded: false });
    const api = requests(() => undefined);
    const view = render(<ScansPage />);
    expect(screen.getByRole("status").textContent).toContain("Loading workspace scan records");
    vi.mocked(useCurrentUser).mockReturnValue({ ...session, workspaceId: undefined });
    view.rerender(<ScansPage />);
    expect(screen.getByRole("alert").textContent).toContain("Workspace context unavailable");
    expect(api.fetch).not.toHaveBeenCalled();
  });

  it("distinguishes a failed history load from an empty successful retry", async () => {
    let available = false;
    const api = requests((url) => {
      if (url.pathname === "/api/targets") return Response.json([target]);
      if (url.pathname === "/api/scans") {
        return available ? Response.json([]) : Response.json({ error: "Fixture history unavailable." }, { status: 503 });
      }
    });
    render(<ScansPage />);
    expect(table().getByText("Loading scan jobs...")).toBeTruthy();
    expect(await table().findByText(/Scan history is unavailable/)).toBeTruthy();
    expect((await screen.findByRole("alert")).textContent).toContain("Fixture history unavailable.");
    expect(screen.getByText("Returned scan history entries").nextElementSibling?.textContent).toBe("—");

    available = true;
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await table().findByText(/No scan records returned/)).toBeTruthy();
    expect(screen.getByText("Returned scan history entries").nextElementSibling?.textContent).toBe("0");
    expect(screen.queryByRole("alert")).toBeNull();
    expect(api.writes()).toEqual([]);
  });

  it("keeps history and the selected record available during a failed refresh", async () => {
    const connections = stubWorkspaceEventSource();
    let available = true;
    const api = requests((url) => {
      if (url.pathname === "/api/targets") return Response.json([target]);
      if (url.pathname === "/api/scans") {
        return available ? Response.json([saved, simulated]) : new Response(null, { status: 502 });
      }
    });
    render(<ScansPage />);
    await table().findByText(simulated.targetName!);
    const sampleRow = within(table().getByRole("row", { name: /Recorded simulation/ }));
    expect(sampleRow.getByText("Sample only")).toBeTruthy();
    expect(sampleRow.queryByRole("link", { name: /Findings/ })).toBeNull();
    fireEvent.click(sampleRow.getByRole("button", { name: "View Logs" }));
    expect(screen.getByText("Sample simulation completed")).toBeTruthy();

    available = false;
    act(() => connections[0].emit("scan_progress", { type: "SCAN_PROGRESS" }));
    expect((await screen.findByRole("alert")).textContent).toContain("Failed to load scan telemetry");
    expect(table().getByText(saved.targetName!)).toBeTruthy();
    expect(screen.getByText("Sample simulation completed")).toBeTruthy();
    expect(screen.queryByText(/Scan history is unavailable/)).toBeNull();
    expect(screen.getByText("Returned scan history entries").nextElementSibling?.textContent).toBe("2");
    expect(api.writes()).toEqual([]);
  });

  it("uses authoritative records after overlapping refreshes resolve out of order", async () => {
    const pending = Promise.withResolvers<Response>();
    let reads = 0;
    const api = requests((url) => {
      if (url.pathname === "/api/targets") return Response.json([target]);
      if (url.pathname !== "/api/scans") return;
      reads += 1;
      if (reads === 2) return pending.promise;
      return Response.json(reads === 1 ? [saved] : [simulated]);
    });
    render(<ScansPage />);
    await table().findByText(saved.targetName!);
    const refresh = screen.getByRole("button", { name: "Refresh" });
    fireEvent.click(refresh);
    const replaced = api.fetch.mock.calls.filter(([url]) => url === "/api/scans")[1]?.[1]?.signal;
    expect(replaced?.aborted).toBe(false);
    fireEvent.click(refresh);

    expect(await table().findByText(simulated.targetName!)).toBeTruthy();
    expect(replaced?.aborted).toBe(true);
    await act(async () => pending.resolve(Response.json([saved])));
    expect(table().queryByText(saved.targetName!)).toBeNull();
    expect(screen.getByText("Sample simulation completed")).toBeTruthy();
  });

  it("shows logged evidence to an auditor without a simulation action and copies only the selected record", async () => {
    vi.mocked(useCurrentUser).mockReturnValue({ ...session, role: "AUDITOR" });
    const clipboard = { writeText: vi.fn().mockResolvedValue(undefined) };
    vi.stubGlobal("navigator", Object.create(navigator, { clipboard: { value: clipboard } }));
    const api = requests((url) => {
      if (url.pathname === "/api/targets") return Response.json([target]);
      if (url.pathname === "/api/scans") return Response.json([saved, simulated]);
    });
    render(<ScansPage />);
    expect(await screen.findByText("Recorded audit completed")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "New Scan" })).toBeNull();
    expect(table().getByRole("link", { name: "Findings (2)" }).getAttribute("href"))
      .toBe("/dashboard/vulnerabilities?targetId=asset%20%26%20staging");

    fireEvent.click(within(table().getByRole("row", { name: /Recorded simulation/ })).getByRole("button", { name: "View Logs" }));
    fireEvent.click(screen.getByRole("button", { name: "Copy Logs" }));
    expect(await screen.findByRole("button", { name: "Copied" })).toBeTruthy();
    expect(clipboard.writeText).toHaveBeenCalledExactlyOnceWith("Sample simulation completed");
    expect(api.writes()).toEqual([]);
  });
});

describe("sample simulation workflow", () => {
  it("renders fragmented progress and sample findings, then reloads history only after a confirmed simulation", async () => {
    const stream = fixtureStream();
    let records: ScanJobDto[] = [];
    const api = requests((url, init) => {
      if (url.pathname === "/api/targets") return Response.json([target]);
      if (url.pathname === "/api/scans") return Response.json(records);
      if (url.pathname === "/api/scans/stream" && init.method === "POST") return stream.response;
    });
    render(<ScansPage />);
    await table().findByText(/No scan records returned/);
    const dialog = openSimulation();
    fireEvent.click(dialog.getByRole("button", { name: /SSL \/ TLS Audit/ }));
    fireEvent.click(dialog.getByRole("button", { name: "Start simulation" }));
    expect(await screen.findByText("Simulation progress (5%)")).toBeTruthy();
    const progress = frame({ type: "LOG", message: "Fixture processing began", progress: 37 });
    await act(async () => {
      stream.text(progress.slice(0, 21));
      stream.text(progress.slice(21));
      stream.text(frame({
        type: "FINDING", evidenceMode: "SIMULATED",
        finding: { severity: "INFO", title: "Synthetic example record", affectedUrl: target.url },
      }));
    });
    expect(await screen.findByText("Simulation progress (37%)")).toBeTruthy();
    expect(screen.getByText(/\[Sample finding\].*Synthetic example record/)).toBeTruthy();
    expect(table().queryByText(simulated.targetName!)).toBeNull();
    expect(api.fetch.mock.calls.filter(([url]) => url === "/api/scans")).toHaveLength(1);

    records = [simulated];
    await act(async () => stream.text(frame({ type: "COMPLETE", message: "Sample finished", scanJob: simulated })));
    const row = within(await table().findByRole("row", { name: /Recorded simulation/ }));
    expect(row.getByText("Sample only")).toBeTruthy();
    expect(row.queryByRole("link", { name: /Findings/ })).toBeNull();
    expect(await screen.findByText("Sample simulation completed")).toBeTruthy();
    expect(screen.queryByText(/Simulation progress/)).toBeNull();
    expect(stream.cancel).toHaveBeenCalledOnce();
    expect(api.writes()).toEqual([{
      url: "/api/scans/stream", method: "POST",
      body: { targetId: target.id, profile: "SSL_AUDIT", mockMode: true },
    }]);
  });

  it("preserves a custom draft after a rejected request, then keeps logs when a retry disconnects", async () => {
    let allowed = false;
    const destination = "https://custom.example.test";
    const api = requests((url, init) => {
      if (url.pathname === "/api/targets") return Response.json([target]);
      if (url.pathname === "/api/scans") return Response.json([saved]);
      if (url.pathname === "/api/scans/stream" && init.method === "POST") {
        return allowed ? new Response(frame({ type: "LOG", progress: 20, message: "Sample log before disconnect" }))
          : Response.json({ error: "Simulation is temporarily unavailable." }, { status: 503 });
      }
    });
    render(<ScansPage />);
    await table().findByText(saved.targetName!);
    const first = openSimulation();
    fireEvent.change(first.getByLabelText("Monitored Target"), { target: { value: "" } });
    fireEvent.change(first.getByLabelText("Custom Target URL"), { target: { value: destination } });
    fireEvent.click(first.getByRole("button", { name: "Start simulation" }));
    expect((await screen.findByRole("alert")).textContent).toContain("Simulation is temporarily unavailable.");
    expect(screen.getByText("Scan stream interrupted")).toBeTruthy();
    allowed = true;

    const retry = openSimulation();
    expect((retry.getByLabelText("Custom Target URL") as HTMLInputElement).value).toBe(destination);
    fireEvent.click(retry.getByRole("button", { name: "Start simulation" }));
    expect(await screen.findByText("Sample log before disconnect")).toBeTruthy();
    expect((await screen.findByRole("alert")).textContent).toContain("The scan connection ended before completion.");
    expect(api.fetch.mock.calls.filter(([url]) => url === "/api/scans")).toHaveLength(1);
    expect(api.writes().map(({ body }) => body)).toEqual(Array.from({ length: 2 }, () => ({
      targetUrl: destination, profile: "OWASP_TOP_10", mockMode: true,
    })));

    fireEvent.click(table().getByRole("button", { name: "View Logs" }));
    expect(screen.queryByText("Sample log before disconnect")).toBeNull();
    expect(screen.getByText("Recorded audit completed")).toBeTruthy();
  });

  it("clears prior records and cancels an active simulation when the workspace changes", async () => {
    const pending = Promise.withResolvers<Response>();
    const next = { ...simulated, id: "new-space-record", targetName: "New workspace record" };
    let switched = false;
    const api = requests((url, init) => {
      if (url.pathname === "/api/targets") return Response.json(switched ? [] : [target]);
      if (url.pathname === "/api/scans") return Response.json(switched ? [next] : [saved]);
      if (url.pathname === "/api/scans/stream" && init.method === "POST") return pending.promise;
    });
    const view = render(<ScansPage />);
    await table().findByText(saved.targetName!);
    fireEvent.click(openSimulation().getByRole("button", { name: "Start simulation" }));
    expect(await screen.findByText("Simulation progress (5%)")).toBeTruthy();
    const oldStream = api.fetch.mock.calls.find(([url]) => url === "/api/scans/stream")?.[1]?.signal;

    switched = true;
    vi.mocked(useCurrentUser).mockReturnValue({ ...session, workspaceId: "workspace-b" });
    view.rerender(<ScansPage />);
    expect(table().queryByText(saved.targetName!)).toBeNull();
    expect(oldStream?.aborted).toBe(true);
    expect(await table().findByText(next.targetName!)).toBeTruthy();
    await act(async () => pending.resolve(new Response(frame({ type: "COMPLETE", message: "Old sample", scanJob: simulated }))));
    expect(screen.queryByText("Old sample")).toBeNull();
    expect(table().queryByText(simulated.targetName!)).toBeNull();
    expect(api.fetch.mock.calls.filter(([url]) => url === "/api/scans")).toHaveLength(2);
  });
});

it.each(["/api/targets", "/api/scans"])("redirects when the session expires during %s", async endpoint => {
  const assign = observeNavigation();
  const api = requests(url => url.pathname === endpoint ? new Response(null, { status: 401 }) : Response.json([]));
  render(<ScansPage />);
  await act(async () => {});
  expect(assign).toHaveBeenCalledWith("/login");
  expect(api.writes()).toEqual([]);
});
it("distinguishes an offline history request from an empty workspace", async () => {
  requests(url => url.pathname === "/api/scans" ? Promise.reject(new TypeError("Offline")) : Response.json([target]));
  render(<ScansPage />);
  expect((await screen.findByRole("alert")).textContent).toContain("Network error while loading scans");
  expect(table().queryByText(/No scan records returned/)).toBeNull();
});
