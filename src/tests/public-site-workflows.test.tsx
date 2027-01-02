// @vitest-environment jsdom

import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import LandingPage from "@/components/landing/LandingPage";
import { Navbar } from "@/components/layout/Navbar";
import { BRAND } from "@/config/brand";
import { WorkspaceEntry } from "@/components/landing/WorkspaceEntry";

let viewport: MediaQueryList;
beforeEach(() => {
  viewport = Object.assign(new EventTarget(), { matches: false, media: "(min-width: 1024px)" }) as MediaQueryList;
  vi.stubGlobal("matchMedia", vi.fn(() => viewport));
  history.replaceState(null, "", "/");
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

function openMenu() {
  const toggle = screen.getByRole("button", { name: "Toggle navigation menu" });
  fireEvent.click(toggle);
  const menu = document.getElementById(toggle.getAttribute("aria-controls")!)!;
  expect(toggle.getAttribute("aria-expanded")).toBe("true");
  expect(menu.hidden).toBe(false);
  return { toggle, menu };
}

it("links back to home sections from a documentation page", () => {
  history.replaceState(null, "", "/docs/self-hosting");
  render(<Navbar />);
  const { menu } = openMenu();
  expect(within(menu).getByRole("link", { name: "Engineering tools" }).getAttribute("href")).toBe("/#features");
  expect(within(menu).getByRole("link", { name: "Simulation API" }).getAttribute("href")).toBe("/#engine");
});

it("restores toggle focus when the mobile navigation is dismissed with Escape", () => {
  render(<Navbar />);
  const { toggle, menu } = openMenu();
  const docs = within(menu).getByRole("link", { name: "Docs" });
  docs.focus();
  fireEvent.keyDown(docs, { key: "Escape" });
  expect(document.activeElement).toBe(toggle);
  expect(toggle.getAttribute("aria-expanded")).toBe("false");
  expect(menu.hidden).toBe(true);
});

it("closes mobile navigation at the desktop breakpoint and keeps it closed when returning", () => {
  render(<Navbar />);
  const { toggle, menu } = openMenu();
  act(() => {
    Object.assign(viewport, { matches: true });
    viewport.dispatchEvent(new Event("change"));
  });
  act(() => {
    Object.assign(viewport, { matches: false });
    viewport.dispatchEvent(new Event("change"));
  });
  expect(toggle.getAttribute("aria-expanded")).toBe("false");
  expect(menu.hidden).toBe(true);
});

it.each(["Docs", "Sign in", "Workspace"])("dismisses mobile navigation after following %s", (name) => {
  render(<Navbar />);
  const { toggle, menu } = openMenu();
  const link = within(menu).getByRole("link", { name });
  link.addEventListener("click", event => event.preventDefault());
  fireEvent.click(link);
  expect(toggle.getAttribute("aria-expanded")).toBe("false");
  expect(menu.hidden).toBe(true);
});

it.each([
  [{ authenticated: false, publicRegistrationEnabled: true }, "Get started free", "/register"],
  [{ authenticated: false, publicRegistrationEnabled: false }, "Sign in", "/login"],
  [{ authenticated: true, publicRegistrationEnabled: false }, "Open workspace", "/dashboard"],
] as const)("offers the account action supported by the session", async (session, label, url) => {
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue(Response.json(session)));
  render(<WorkspaceEntry />);
  expect((await screen.findByRole("link", { name: label })).getAttribute("href")).toBe(url);
});

it("updates the displayed capability panel with the keyboard and explains scan availability", () => {
  render(<LandingPage />);
  const tabs = within(screen.getByRole("tablist", { name: "Capability views" }));
  const all = tabs.getAllByRole("tab");
  all[0].focus();
  fireEvent.keyDown(all[0], { key: "ArrowRight" });
  expect(all[1].getAttribute("aria-selected")).toBe("true");
  expect(document.activeElement).toBe(all[1]);
  expect(screen.getByRole("tabpanel").getAttribute("aria-labelledby")).toBe(all[1].id);
  const question = screen.getByText(/What types of security scans does/);
  const details = question.closest("details")!;
  fireEvent.click(question);
  expect(details.open).toBe(true);
  expect(within(details).getByText(/Live network audits are paused/)).toBeTruthy();
});

it("keeps clone confirmation visible for a full interval after the latest successful copy", async () => {
  vi.useFakeTimers();
  const writeText = vi.fn<(value: string) => Promise<void>>().mockResolvedValue(undefined);
  vi.stubGlobal("navigator", { clipboard: { writeText } });
  render(<LandingPage />);
  const copy = screen.getByRole("button", { name: "Copy repository clone command" });
  await act(async () => fireEvent.click(copy));
  await act(() => vi.advanceTimersByTimeAsync(1500));
  await act(async () => fireEvent.click(copy));
  await act(() => vi.advanceTimersByTimeAsync(600));
  expect(screen.getByRole("button", { name: "Repository clone command copied" })).toBeTruthy();
  await act(() => vi.advanceTimersByTimeAsync(1400));
  expect(screen.getByRole("button", { name: "Copy repository clone command" })).toBeTruthy();
  const command = `git clone ${BRAND.githubRepoUrl}.git`;
  expect(writeText.mock.calls).toEqual([[command], [command]]);
});

it("copies the displayed offline example for this origin only after the clipboard accepts it", async () => {
  vi.useFakeTimers();
  const writeText = vi.fn<(value: string) => Promise<void>>()
    .mockRejectedValueOnce(new Error("Clipboard blocked")).mockResolvedValueOnce(undefined);
  vi.stubGlobal("navigator", { clipboard: { writeText } });
  const fetch = vi.fn<(url: string) => Promise<Response>>().mockResolvedValue(new Response(null, { status: 503 }));
  vi.stubGlobal("fetch", fetch);
  render(<LandingPage />);
  const copy = screen.getByRole("button", { name: "Copy cURL" });
  await act(async () => fireEvent.click(copy));
  expect(screen.getByRole("button", { name: "Copy cURL" })).toBeTruthy();
  await act(async () => fireEvent.click(copy));
  expect(screen.getByRole("button", { name: "Copied" })).toBeTruthy();
  expect(writeText.mock.calls[1][0]).toContain(window.location.origin);
  expect(writeText.mock.calls[1][0]).toContain('"mockMode": true');
  expect(fetch).toHaveBeenCalledTimes(1);
  expect(fetch.mock.calls[0][0]).toBe("/api/auth/session?bootstrap=1");
  await act(() => vi.advanceTimersByTimeAsync(2000));
  expect(screen.getByRole("button", { name: "Copy cURL" })).toBeTruthy();
});
