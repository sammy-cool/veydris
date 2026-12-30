// @vitest-environment jsdom

import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { OnboardingModal } from "@/components/dashboard/OnboardingModal";
import { useCurrentUser } from "@/hooks/useCurrentUser";
import { stubWorkspaceFetch, workspaceSession as session } from "./fixtures/workspace-screen";

const navigation = vi.hoisted(() => ({ pathname: "/dashboard" }));
vi.mock("next/navigation", () => ({ usePathname: () => navigation.pathname }));
vi.mock("@/hooks/useCurrentUser", () => ({ useCurrentUser: vi.fn() }));

const dismissed = `veydris_onboarding_dismissed_${session.workspaceId}_${session.email}`;
const later = `veydris_onboarding_later_${session.workspaceId}_${session.email}`;
let api: ReturnType<typeof stubWorkspaceFetch> | undefined;

function stats(targets = 0, scans = 0, audits = 0) {
  return Response.json({
    totalTargets: targets, recentScans: Array.from({ length: scans }, (_, index) => ({ id: String(index) })),
    codeQuality: { totalAudits: audits },
  });
}

function requests(handler: () => Response | Promise<Response> = () => stats()) {
  api = stubWorkspaceFetch((url, init) => {
    if (url.pathname === "/api/stats" && !init.method) return handler();
  });
  return api;
}

function openGuide() {
  act(() => window.dispatchEvent(new Event("veydris:open-onboarding")));
}

function dialog() {
  return screen.getByRole("dialog", { name: /Welcome to Veydris/i });
}

async function advance(ms: number) {
  await act(async () => vi.advanceTimersByTimeAsync(ms));
}

beforeEach(() => {
  api = undefined;
  navigation.pathname = "/dashboard";
  vi.mocked(useCurrentUser).mockReturnValue(session);
  localStorage.clear();
  sessionStorage.clear();
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  api?.assertExpectedRequests();
});

it("auto-opens after a confirmed empty inventory and remembers Later only for this browser session", async () => {
  vi.useFakeTimers();
  const network = requests();
  const view = render(<OnboardingModal />);
  await advance(349);
  expect(screen.queryByRole("dialog")).toBeNull();
  await advance(1);
  expect(within(dialog()).getByText("0 targets · 0 recent scan records · 0 code analyses")).toBeTruthy();
  fireEvent.click(within(dialog()).getByRole("button", { name: "Remind Me Later" }));
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(sessionStorage.getItem(later)).toBe("1");
  expect(localStorage.getItem(dismissed)).toBeNull();
  view.unmount();
  render(<OnboardingModal />);
  await advance(400);
  expect(network.fetch).toHaveBeenCalledTimes(1);
  expect(screen.queryByRole("dialog")).toBeNull();
  openGuide();
  await advance(5);
  expect(dialog()).toBeTruthy();
});

it("never interrupts another open dialog and persists automatic opt-out for this workspace and account", async () => {
  vi.useFakeTimers();
  const network = requests();
  const view = render(<><div role="dialog" aria-label="Existing task" /><OnboardingModal /></>);
  await advance(500);
  expect(screen.getAllByRole("dialog")).toHaveLength(1);
  view.rerender(<><div hidden /><OnboardingModal /></>);
  openGuide();
  await advance(5);
  fireEvent.click(within(dialog()).getByRole("button", { name: "Don't Show Automatically" }));
  expect(localStorage.getItem(dismissed)).toBe("1");
  expect(sessionStorage.getItem(later)).toBeNull();
  view.unmount();
  render(<OnboardingModal />);
  await advance(500);
  expect(network.fetch).toHaveBeenCalledTimes(2);
  expect(screen.queryByRole("dialog")).toBeNull();
});

it("waits for a resolved workspace and discards late progress after a workspace switch", async () => {
  navigation.pathname = "/dashboard/reports";
  const pending = Promise.withResolvers<Response>();
  let load = () => pending.promise;
  const network = requests(() => load());
  vi.mocked(useCurrentUser).mockReturnValue({ ...session, loaded: false });
  const view = render(<OnboardingModal />);
  openGuide();
  expect(network.fetch).not.toHaveBeenCalled();
  expect(screen.queryByRole("dialog")).toBeNull();

  vi.mocked(useCurrentUser).mockReturnValue(session);
  view.rerender(<OnboardingModal />);
  openGuide();
  const first = network.fetch.mock.calls[0][1]?.signal;
  load = async () => stats(2, 1, 3);
  vi.mocked(useCurrentUser).mockReturnValue({ ...session, workspaceId: "workspace-b", workspaceName: "Second workspace" });
  view.rerender(<OnboardingModal />);
  expect(first?.aborted).toBe(true);
  expect(screen.queryByRole("dialog")).toBeNull();
  openGuide();
  expect(await screen.findByText("2 targets · 1 recent scan records · 3 code analyses")).toBeTruthy();
  expect(within(dialog()).getAllByText("Records exist")).toHaveLength(3);
  await act(async () => pending.resolve(stats(9, 0, 0)));
  expect(screen.queryByText(/9 targets/)).toBeNull();
  expect(within(dialog()).getByText("Second workspace")).toBeTruthy();
});

it("prioritizes a manually opened guide over a pending automatic request", async () => {
  const stale = Promise.withResolvers<Response>();
  let count = 0;
  const network = requests(() => ++count === 1 ? stale.promise : stats(3, 2, 1));
  render(<OnboardingModal />);
  const auto = network.fetch.mock.calls[0][1]?.signal;
  openGuide();
  expect(auto?.aborted).toBe(true);
  expect(await screen.findByText("3 targets · 2 recent scan records · 1 code analyses")).toBeTruthy();
  await act(async () => stale.resolve(stats(0)));
  expect(screen.queryByText(/0 targets/)).toBeNull();
});

it("shows unavailable counts to auditors and keeps navigation available", async () => {
  navigation.pathname = "/dashboard/reports";
  vi.mocked(useCurrentUser).mockReturnValue({ ...session, role: "AUDITOR" });
  requests(() => new Response(null, { status: 503 }));
  render(<OnboardingModal />);
  openGuide();
  expect(within(dialog()).getByText(/read-only AUDITOR permissions/)).toBeTruthy();
  expect(within(dialog()).getByText("Workspace record counts unavailable")).toBeTruthy();
  const link = within(dialog()).getByRole("link", { name: "SBOM & Supply Chain" });
  expect(link.getAttribute("href")).toBe("/dashboard/supply-chain");
  link.addEventListener("click", event => event.preventDefault(), { once: true });
  await act(async () => fireEvent.click(link));
  expect(screen.queryByRole("dialog")).toBeNull();
});
