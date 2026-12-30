// @vitest-environment jsdom

import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { TopHeader } from "@/components/layout/TopHeader";
import { MobileNavContext } from "@/components/layout/DashboardShell";
import { stubWorkspaceEventSource, stubWorkspaceFetch } from "./fixtures/workspace-screen";

const push = vi.hoisted(() => vi.fn());
vi.mock("next/navigation", () => ({ useRouter: () => ({ push }) }));

const record = {
  id: "fixture-a", title: "Recorded configuration & review", severity: "HIGH", status: "OPEN",
  targetName: "Catalog", affectedUrl: "https://catalog.example.test",
};

let api: ReturnType<typeof stubWorkspaceFetch> | undefined;
function requests(handler: Parameters<typeof stubWorkspaceFetch>[0]) {
  api = stubWorkspaceFetch(handler);
  return api;
}

function trigger() {
  return screen.getByRole("button", { name: "Security Notifications" });
}

function panel() {
  return within(screen.getByRole("dialog", { name: "Workspace notifications" }));
}

beforeEach(() => {
  push.mockReset();
  api = undefined;
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  api?.assertExpectedRequests();
});

it("routes a trimmed and encoded search and dispatches header actions", () => {
  const routeEvents = ["veydris:open-onboarding", "veydris:open-command-palette"];
  const dispatched = vi.fn();
  for (const event of routeEvents) window.addEventListener(event, dispatched);
  const toggle = vi.fn();
  const newScan = vi.fn();
  try {
    render(<MobileNavContext.Provider value={{ isMobileOpen: true, toggleMobileMenu: toggle, setIsMobileOpen: vi.fn() }}>
      <TopHeader title="Review records" description="Workspace records" onNewScanClick={newScan} />
    </MobileNavContext.Provider>);
    const search = screen.getByRole("textbox", { name: "Search CVEs or endpoints" });
    const form = search.closest("form")!;
    fireEvent.change(search, { target: { value: "  " } });
    fireEvent.submit(form);
    expect(push).not.toHaveBeenCalled();
    fireEvent.change(search, { target: { value: "  reviewed & pending  " } });
    fireEvent.submit(form);
    expect(push).toHaveBeenCalledExactlyOnceWith("/dashboard/vulnerabilities?q=reviewed%20%26%20pending");
    const menu = screen.getByRole("button", { name: "Toggle Navigation Menu" });
    expect(menu.getAttribute("aria-controls")).toBe("mobile-navigation");
    fireEvent.click(menu);
    expect(toggle).toHaveBeenCalledOnce();
    fireEvent.click(screen.getByRole("button", { name: "Open Quickstart Onboarding Guide" }));
    fireEvent.click(screen.getByRole("button", { name: "Open Command Palette" }));
    expect(dispatched.mock.calls.map(([event]) => event.type)).toEqual(routeEvents);
    fireEvent.click(screen.getByRole("button", { name: "New Scan" }));
    expect(newScan).toHaveBeenCalledOnce();
  } finally {
    for (const event of routeEvents) window.removeEventListener(event, dispatched);
  }
});

it("loads bounded workspace records on opening and restores focus when Escape closes the panel", async () => {
  const streams = stubWorkspaceEventSource();
  const network = requests((url) => {
    if (url.pathname === "/api/vulnerabilities") return Response.json([
      record, { ...record, id: "fixture-b", title: "Critical review note", severity: "CRITICAL" },
      { ...record, id: "fixture-c", title: "Low review note", severity: "LOW" },
    ]);
    if (url.pathname === "/api/scans") return Response.json([
      { id: "fixture-scan", status: "SIMULATED", findingsCount: 0, targetUrl: "https://catalog.example.test" },
    ]);
  });
  render(<TopHeader />);
  expect(network.fetch).not.toHaveBeenCalled();
  expect(streams).toHaveLength(0);
  fireEvent.click(trigger());
  expect(trigger().getAttribute("aria-expanded")).toBe("true");
  expect(document.activeElement).toBe(panel().getByRole("button", { name: "Close notifications" }));
  const finding = await panel().findByRole("link", { name: /Recorded configuration & review/ });
  expect(finding.getAttribute("href")).toBe("/dashboard/vulnerabilities?q=Recorded%20configuration%20%26%20review");
  expect(panel().getByRole("link", { name: /SIMULATED.*0 recorded findings/ }).getAttribute("href")).toBe("/dashboard/scans");
  expect(network.fetch.mock.calls.map(([url]) => url)).toEqual(["/api/vulnerabilities?status=OPEN&limit=4", "/api/scans?limit=3"]);
  expect(streams).toHaveLength(1);
  fireEvent.keyDown(document.activeElement!, { key: "Escape" });
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(document.activeElement).toBe(trigger());
  expect(streams[0].close).toHaveBeenCalledOnce();
});

it("reports a failed record read promptly, cancels the stalled sibling, and retries", async () => {
  vi.useFakeTimers();
  stubWorkspaceEventSource();
  const hanging = Promise.withResolvers<Response>();
  let retry = false;
  const network = requests((url) => {
    if (url.pathname === "/api/vulnerabilities") return retry ? Response.json([]) : new Response(null, { status: 503 });
    if (url.pathname === "/api/scans") return retry ? Response.json([]) : hanging.promise;
  });
  render(<TopHeader />);
  fireEvent.click(trigger());
  await act(async () => vi.advanceTimersByTimeAsync(1));
  expect(panel().getByRole("alert").textContent).toContain("Workspace records are unavailable.");
  expect(network.fetch.mock.calls[1][1]?.signal?.aborted).toBe(true);
  const retryButton = panel().getByRole("button", { name: "Retry" });
  retry = true;
  fireEvent.click(retryButton);
  await act(async () => vi.advanceTimersByTimeAsync(1));
  expect(panel().getByRole("status").textContent).toContain("No open finding records");
  expect(document.activeElement).toBe(panel().getByRole("button", { name: "Close notifications" }));
  await act(async () => hanging.resolve(Response.json([])));
  expect(network.fetch).toHaveBeenCalledTimes(4);
});

it("coalesces workspace events and discards a response after the session changes", async () => {
  vi.useFakeTimers();
  const streams = stubWorkspaceEventSource();
  const pending = Promise.withResolvers<Response>();
  let refresh = false;
  const network = requests((url) => {
    if (url.pathname === "/api/vulnerabilities") return refresh ? pending.promise : Response.json([record]);
    if (url.pathname === "/api/scans") return Response.json([]);
  });
  render(<TopHeader />);
  act(() => window.dispatchEvent(new Event("veydris:open-notifications")));
  await act(async () => vi.advanceTimersByTimeAsync(1));
  expect(panel().getByText(/Recorded configuration/)).toBeTruthy();
  refresh = true;
  act(() => {
    streams[0].emit("target_updated", { type: "TARGET_UPDATED" });
    streams[0].emit("scan_progress", { type: "SCAN_PROGRESS" });
    streams[0].emit("audit_recorded", { type: "AUDIT_RECORDED" });
  });
  await act(async () => vi.advanceTimersByTimeAsync(499));
  expect(network.fetch).toHaveBeenCalledTimes(2);
  await act(async () => vi.advanceTimersByTimeAsync(1));
  expect(network.fetch).toHaveBeenCalledTimes(4);
  const signal = network.fetch.mock.calls[2][1]?.signal;
  act(() => window.dispatchEvent(new Event("veydris:session-updated")));
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(document.activeElement).toBe(trigger());
  expect(signal?.aborted).toBe(true);
  expect(streams[0].close).toHaveBeenCalledOnce();
  await act(async () => pending.resolve(Response.json([record])));
  expect(screen.queryByText(/Recorded configuration/)).toBeNull();
});

it("closes on pointer interaction outside the notification panel", async () => {
  stubWorkspaceEventSource();
  requests(() => Response.json([]));
  render(<><button type="button">Outside</button><TopHeader /></>);
  fireEvent.click(trigger());
  await panel().findByText(/No open finding records/);
  fireEvent.mouseDown(screen.getByRole("button", { name: "Outside" }));
  expect(screen.queryByRole("dialog")).toBeNull();
});
