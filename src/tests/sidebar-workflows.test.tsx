// @vitest-environment jsdom

import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { usePathname } from "next/navigation";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { Sidebar } from "@/components/layout/Sidebar";
import { ROLE_CAPABILITIES } from "@/config/rbac";
import { useCurrentUser } from "@/hooks/useCurrentUser";
import { stubWorkspaceFetch, workspaceSession } from "./fixtures/workspace-screen";

vi.mock("next/navigation", () => ({ usePathname: vi.fn() }));
vi.mock("@/hooks/useCurrentUser", () => ({ useCurrentUser: vi.fn() }));

beforeEach(() => {
  vi.mocked(usePathname).mockReturnValue("/dashboard");
  vi.mocked(useCurrentUser).mockReturnValue({ ...workspaceSession, role: "AUDITOR", plan: "PRO" });
});

afterEach(() => {
  cleanup();
  localStorage.clear();
  vi.unstubAllGlobals();
});

it("marks only the current destination and opens the assigned workspace role's permissions", () => {
  const view = render(<Sidebar />);
  const nav = within(screen.getByRole("navigation", { name: "SecOps console navigation" }));
  expect(nav.getByRole("link", { name: "Overview" }).getAttribute("aria-current")).toBe("page");
  expect(nav.getByText(workspaceSession.workspaceName)).toBeTruthy();
  expect(nav.getByText("PRO")).toBeTruthy();

  vi.mocked(usePathname).mockReturnValue("/dashboard/targets/review");
  view.rerender(<Sidebar />);
  expect(nav.getByRole("link", { name: "Overview" }).hasAttribute("aria-current")).toBe(false);
  expect(nav.getByRole("link", { name: "Targets" }).getAttribute("aria-current")).toBe("page");

  const details = screen.getByRole("button", { name: /Workspace Owner.*AUDITOR/ });
  expect(details.getAttribute("aria-expanded")).toBe("false");
  fireEvent.click(details);
  expect(details.getAttribute("aria-expanded")).toBe("true");
  expect(within(screen.getByRole("list")).getAllByRole("listitem").map(item => item.textContent))
    .toEqual(ROLE_CAPABILITIES.AUDITOR.permissions);
  fireEvent.click(details);
  expect(screen.queryByRole("list")).toBeNull();
});

it("restores mobile trigger focus on Escape and opens Quickstart on request", async () => {
  const openGuide = vi.fn();
  const close = vi.fn();
  const drawer = (open: boolean) => <><button type="button">Open navigation</button><Sidebar mobileOpen={open} onCloseMobile={close} /></>;
  const view = render(drawer(false));
  const trigger = screen.getByRole("button", { name: "Open navigation" });
  trigger.focus();
  view.rerender(drawer(true));

  const menu = screen.getByRole("dialog", { name: "Navigation menu" });
  const closeButton = within(menu).getByRole("button", { name: "Close mobile navigation menu" });
  await waitFor(() => expect(document.activeElement).toBe(closeButton));
  expect(document.body.style.overflow).toBe("hidden");
  fireEvent.keyDown(closeButton, { key: "Escape" });
  expect(close).toHaveBeenCalledOnce();
  view.rerender(drawer(false));
  expect(document.activeElement).toBe(trigger);
  expect(document.body.style.overflow).toBe("");

  window.addEventListener("veydris:open-onboarding", openGuide);
  try {
    view.rerender(drawer(true));
    fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: /Quickstart Guide/ }));
    expect(close).toHaveBeenCalledTimes(2);
    expect(openGuide).toHaveBeenCalledOnce();
  } finally {
    window.removeEventListener("veydris:open-onboarding", openGuide);
  }
});

it("keeps one sign-out request in flight and preserves the session cache after failure", async () => {
  localStorage.setItem("veydris_user", "fixture-session");
  const pending = Promise.withResolvers<Response>();
  const api = stubWorkspaceFetch((url, init) => {
    if (url.pathname === "/api/auth/session" && init.method === "DELETE") return pending.promise;
  });
  render(<Sidebar />);
  const signOut = screen.getByRole<HTMLButtonElement>("button", { name: "Sign out of console" });
  fireEvent.click(signOut);
  fireEvent.click(signOut);
  await act(() => pending.resolve(Response.json({ error: "Sign out was unavailable." }, { status: 503 })));

  expect(api.writes()).toEqual([{ url: "/api/auth/session", method: "DELETE" }]);
  expect(screen.getByRole("alert").textContent).toBe("Sign out was unavailable.");
  expect(localStorage.getItem("veydris_user")).toBe("fixture-session");
  expect(signOut.disabled).toBe(false);
  api.assertExpectedRequests();
});

it("clears the old sign-out error on retry and handles an unusable response body", async () => {
  const retry = Promise.withResolvers<Response>();
  let attempts = 0;
  const api = stubWorkspaceFetch((url, init) => {
    if (url.pathname === "/api/auth/session" && init.method === "DELETE") {
      return ++attempts === 1 ? Promise.reject(new TypeError("Disconnected")) : retry.promise;
    }
  });
  render(<Sidebar />);
  const signOut = screen.getByRole("button", { name: "Sign out of console" });
  fireEvent.click(signOut);
  expect((await screen.findByRole("alert")).textContent).toBe("Network error during sign out. Please retry.");
  fireEvent.click(signOut);
  expect(screen.queryByRole("alert")).toBeNull();
  await act(() => retry.resolve(new Response("unavailable", { status: 502 })));
  expect(screen.getByRole("alert").textContent).toBe("Sign out failed (HTTP 502).");
  expect(api.writes()).toHaveLength(2);
  api.assertExpectedRequests();
});
