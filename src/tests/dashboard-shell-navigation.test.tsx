// @vitest-environment jsdom

import { useContext } from "react";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { DashboardShell, MobileNavContext } from "@/components/layout/DashboardShell";

vi.mock("@/components/layout/Sidebar", () => ({
  Sidebar: ({ mobileOpen, onCloseMobile }: { mobileOpen: boolean; onCloseMobile: () => void }) =>
    mobileOpen ? <button onClick={onCloseMobile}>Close navigation</button> : null,
}));
vi.mock("@/components/layout/CommandPalette", () => ({ CommandPalette: () => null }));
vi.mock("@/components/dashboard/OnboardingModal", () => ({ OnboardingModal: () => null }));

let desktop: EventTarget & { matches: boolean };
beforeEach(() => {
  desktop = Object.assign(new EventTarget(), { matches: false });
  vi.stubGlobal("matchMedia", vi.fn(() => desktop));
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function MenuTrigger() {
  const { toggleMobileMenu } = useContext(MobileNavContext);
  return <button onClick={toggleMobileMenu}>Open navigation</button>;
}

function openNavigation() {
  render(<DashboardShell><MenuTrigger /></DashboardShell>);
  fireEvent.click(screen.getByRole("button", { name: "Open navigation" }));
}

function switchToDesktop() {
  desktop.matches = true;
  act(() => { desktop.dispatchEvent(new Event("change")); });
}

it("takes dashboard content and the skip link out of keyboard navigation while the drawer is open", () => {
  openNavigation();
  const main = screen.getByRole("main");
  const skipLink = screen.getByRole("link", { name: "Skip to main content" });
  expect(skipLink.getAttribute("href")).toBe("#main-content");
  expect(main.hasAttribute("inert")).toBe(true);
  expect(skipLink.tabIndex).toBe(-1);
  fireEvent.click(screen.getByRole("button", { name: "Close navigation" }));
  expect(main.hasAttribute("inert")).toBe(false);
  expect(skipLink.tabIndex).toBe(0);
});

it("closes the drawer and restores main focus at the desktop breakpoint", async () => {
  openNavigation();
  act(() => { desktop.dispatchEvent(new Event("change")); });
  expect(screen.getByRole("button", { name: "Close navigation" })).toBeTruthy();
  switchToDesktop();
  expect(screen.queryByRole("button", { name: "Close navigation" })).toBeNull();
  await waitFor(() => expect(document.activeElement).toBe(screen.getByRole("main")));
});

it("leaves focus management to an active modal during desktop resize", async () => {
  openNavigation();
  render(<div role="dialog" aria-modal="true" aria-label="Pending changes" />);
  switchToDesktop();
  await act(() => new Promise<void>((resolve) => requestAnimationFrame(() => resolve())));
  expect(screen.queryByRole("button", { name: "Close navigation" })).toBeNull();
  expect(document.activeElement).toBe(document.body);
});
