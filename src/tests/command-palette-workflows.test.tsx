// @vitest-environment jsdom

import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { CommandPalette } from "@/components/layout/CommandPalette";
import { stubWorkspaceFetch } from "./fixtures/workspace-screen";

const router = vi.hoisted(() => ({ push: vi.fn() }));
vi.mock("next/navigation", () => ({ useRouter: () => router }));

let addedScrollMethod = false;

beforeEach(() => {
  router.push.mockReset();
  addedScrollMethod = !Element.prototype.scrollIntoView;
  if (addedScrollMethod) {
    Object.defineProperty(Element.prototype, "scrollIntoView", { configurable: true, value: vi.fn() });
  }
});

afterEach(() => {
  cleanup();
  if (addedScrollMethod) Reflect.deleteProperty(Element.prototype, "scrollIntoView");
  localStorage.clear();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

function input() {
  return screen.getByRole<HTMLInputElement>("combobox", { name: "Search commands and routes" });
}

function search(value: string) {
  fireEvent.change(input(), { target: { value } });
}

function selected() {
  return screen.getByRole("option", { selected: true });
}

function shortcut(key = "k") {
  fireEvent.keyDown(window, { key, ctrlKey: true });
}

it("opens by shortcut, focuses search, and restores focus and the first option when reopened", async () => {
  render(<><button type="button">Console trigger</button><CommandPalette /></>);
  const trigger = screen.getByRole("button", { name: "Console trigger" });
  trigger.focus();
  shortcut();
  await waitFor(() => expect(document.activeElement).toBe(input()));
  expect(selected().textContent).toContain("Overview");
  fireEvent.keyDown(input(), { key: "ArrowDown" });
  expect(selected().textContent).toContain("Check a page and compare results");
  fireEvent.keyDown(input(), { key: "Escape" });
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(document.activeElement).toBe(trigger);
  fireEvent.keyDown(window, { key: "K", metaKey: true });
  expect(selected().textContent).toContain("Overview");
  shortcut();
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(document.activeElement).toBe(trigger);
});

it("filters by keyword, wraps arrow navigation, and routes Enter to the highlighted command", () => {
  render(<CommandPalette />);
  shortcut();
  const lastOption = screen.getAllByRole("option").at(-1);
  fireEvent.keyDown(input(), { key: "ArrowUp" });
  expect(selected()).toBe(lastOption);
  expect(input().getAttribute("aria-activedescendant")).toBe(lastOption?.id);
  fireEvent.keyDown(input(), { key: "ArrowDown" });
  expect(selected().textContent).toContain("Overview");

  search("  CYCLONEDX  ");
  expect(screen.getAllByRole("option")).toHaveLength(1);
  expect(selected().textContent).toContain("Supply Chain Evidence");
  fireEvent.keyDown(input(), { key: "Enter" });
  expect(router.push).toHaveBeenCalledExactlyOnceWith("/dashboard/supply-chain");
  expect(screen.queryByRole("dialog")).toBeNull();
});

it("ignores Enter on an empty result and opens the selected endpoint in an isolated tab", () => {
  const open = vi.spyOn(window, "open").mockReturnValue(null);
  render(<CommandPalette />);
  act(() => window.dispatchEvent(new Event("veydris:open-command-palette")));
  search("fixture-no-command");
  expect(screen.getByText("No matching routes or actions found.")).toBeTruthy();
  expect(input().hasAttribute("aria-activedescendant")).toBe(false);
  fireEvent.keyDown(input(), { key: "Enter" });
  expect(router.push).not.toHaveBeenCalled();

  search("Endpoints");
  const option = screen.getByRole("option", { name: /System health endpoint/ });
  const button = within(option).getByRole("button");
  fireEvent.mouseEnter(button);
  expect(selected()).toBe(option);
  fireEvent.click(button);
  expect(open).toHaveBeenCalledExactlyOnceWith("/api/health", "_blank", "noopener,noreferrer");
  expect(screen.queryByRole("dialog")).toBeNull();
});

it("dispatches the workspace notifications action and closes by the close control or backdrop", () => {
  const notified = vi.fn();
  window.addEventListener("veydris:open-notifications", notified, { once: true });
  try {
    render(<CommandPalette />);
    shortcut();
    fireEvent.click(screen.getByRole("button", { name: "Close command palette" }));
    expect(screen.queryByRole("dialog")).toBeNull();
    shortcut();
    fireEvent.click(screen.getByRole("dialog"));
    expect(screen.getByRole("dialog")).toBeTruthy();
    fireEvent.click(screen.getByRole("dialog").parentElement!);
    expect(screen.queryByRole("dialog")).toBeNull();
    shortcut();
    search("workspace notifications");
    fireEvent.keyDown(input(), { key: "Enter" });
    expect(notified).toHaveBeenCalledTimes(1);
    expect(router.push).not.toHaveBeenCalled();
  } finally {
    window.removeEventListener("veydris:open-notifications", notified);
  }
});

it.each([false, true])("retains the cached user when sign out fails (network failure %s)", async (reject) => {
  const settled = Promise.withResolvers<Response>();
  const api = stubWorkspaceFetch((url, init) => {
    if (url.pathname === "/api/auth/session" && init.method === "DELETE") return settled.promise;
  });
  localStorage.setItem("veydris_user", "fixture-user");
  render(<CommandPalette />);
  shortcut();
  search("sign out");
  fireEvent.keyDown(input(), { key: "Enter" });
  await act(async () => {
    if (reject) settled.reject(new Error("Offline"));
    else settled.resolve(new Response(null, { status: 503 }));
  });
  expect(localStorage.getItem("veydris_user")).toBe("fixture-user");
  expect(api.writes()).toEqual([{ url: "/api/auth/session", method: "DELETE" }]);
  api.assertExpectedRequests();
});
