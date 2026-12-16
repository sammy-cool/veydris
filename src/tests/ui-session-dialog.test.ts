import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { CurrentUserSession } from "@/hooks/useCurrentUser";

type StateEntry = { value: unknown };
type KeyEvent = { key: string; shiftKey?: boolean; preventDefault: () => void };

const states: StateEntry[] = [];
const cleanups: Array<() => void> = [];
const listeners = new Map<string, Set<(event: KeyEvent) => void>>();

beforeEach(() => {
  vi.doMock("react", async () => {
    const actual = await vi.importActual<typeof import("react")>("react");
    return {
      ...actual,
      useState: (initial: unknown) => {
        const state = { value: initial };
        states.push(state);
        return [state.value, (next: unknown) => {
          state.value = typeof next === "function" ? next(state.value) : next;
        }];
      },
      useRef: (initial: unknown) => ({ current: initial }),
      useEffect: (effect: () => void | (() => void)) => {
        const cleanup = effect();
        if (cleanup) cleanups.push(cleanup);
      },
    };
  });
  vi.stubGlobal("window", {
    addEventListener: (type: string, listener: (event: KeyEvent) => void) => {
      if (!listeners.has(type)) listeners.set(type, new Set());
      listeners.get(type)!.add(listener);
    },
    removeEventListener: (type: string, listener: (event: KeyEvent) => void) => {
      listeners.get(type)?.delete(listener);
    },
  });
});

afterEach(() => {
  while (cleanups.length) cleanups.pop()!();
  states.length = 0;
  listeners.clear();
  vi.unstubAllGlobals();
  vi.doUnmock("react");
  vi.resetModules();
  vi.useRealTimers();
});

function emit(type: string, event: KeyEvent = { key: "", preventDefault: vi.fn() }) {
  for (const listener of listeners.get(type) || []) listener(event);
}

const authenticated = (role = "ADMIN") => ({
  authenticated: true,
  user: { email: "owner@workspace.test", name: "Workspace Owner", role, workspaceId: "workspace-1" },
});

describe("Session display when browser storage is unavailable", () => {
  it("applies the authenticated role even when saving the optional cache fails", async () => {
    vi.stubGlobal("localStorage", {
      getItem: () => null,
      setItem: () => { throw new Error("Storage quota exceeded"); },
      removeItem: vi.fn(),
    });
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(Response.json(authenticated())));
    const { useCurrentUser } = await import("@/hooks/useCurrentUser");
    useCurrentUser();

    await vi.waitFor(() => expect(states[0].value).toMatchObject({ role: "ADMIN", loaded: true, workspaceId: "workspace-1" }));
  });

  it("clears the displayed cached role after 401 even when storage removal is blocked", async () => {
    vi.stubGlobal("localStorage", {
      getItem: () => JSON.stringify(authenticated().user),
      setItem: vi.fn(),
      removeItem: () => { throw new Error("Storage access denied"); },
    });
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response("", { status: 401 })));
    const { useCurrentUser } = await import("@/hooks/useCurrentUser");
    useCurrentUser();

    await vi.waitFor(() => expect(states[0].value).toMatchObject({ role: "AUDITOR", loaded: true }));
    expect((states[0].value as CurrentUserSession).workspaceId).toBeUndefined();
  });

  it("does not let an older session response overwrite a newer refreshed role", async () => {
    let resolveOldBody!: (value: unknown) => void;
    const oldBody = new Promise((resolve) => { resolveOldBody = resolve; });
    const readOldBody = vi.fn(() => oldBody);
    vi.stubGlobal("localStorage", { getItem: () => null, setItem: vi.fn(), removeItem: vi.fn() });
    vi.stubGlobal("fetch", vi.fn()
      .mockResolvedValueOnce({ status: 200, ok: true, json: readOldBody })
      .mockResolvedValueOnce(Response.json(authenticated("AUDITOR"))));
    const { useCurrentUser } = await import("@/hooks/useCurrentUser");
    useCurrentUser();
    await vi.waitFor(() => expect(readOldBody).toHaveBeenCalled());

    emit("veydris:session-updated");
    await vi.waitFor(() => expect(states[0].value).toMatchObject({ role: "AUDITOR", loaded: true }));
    resolveOldBody(authenticated("ADMIN"));
    await oldBody;
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(states[0].value).toMatchObject({ role: "AUDITOR", loaded: true });
  });
});

describe("Nested dialog keyboard ownership", () => {
  it("Escape closes only the top dialog and leaves its underlying form open", async () => {
    vi.useFakeTimers();
    const trigger = { focus: vi.fn() };
    const underlyingInput = { offsetParent: {}, focus: vi.fn() };
    const topInput = { offsetParent: {}, focus: vi.fn() };
    const doc = { activeElement: trigger, body: { dataset: {}, style: { overflow: "auto" } } };
    vi.stubGlobal("document", doc);
    const container = (input: typeof topInput) => ({
      querySelector: () => null,
      querySelectorAll: () => [input],
      focus: vi.fn(),
    }) as unknown as HTMLElement;
    const { useDialogLifecycle } = await import("@/hooks/useDialogLifecycle");
    const closeUnderlying = vi.fn();
    const closeTop = vi.fn();
    useDialogLifecycle(true, closeUnderlying, { current: container(underlyingInput) });
    doc.activeElement = underlyingInput;
    useDialogLifecycle(true, closeTop, { current: container(topInput) });
    vi.runAllTimers();

    expect(underlyingInput.focus).not.toHaveBeenCalled();
    expect(topInput.focus).toHaveBeenCalledOnce();
    emit("keydown", { key: "Escape", preventDefault: vi.fn() });
    expect(closeTop).toHaveBeenCalledOnce();
    expect(closeUnderlying).not.toHaveBeenCalled();

    cleanups.pop()!();
    expect(doc.body.style.overflow).toBe("hidden");
    expect(underlyingInput.focus).toHaveBeenCalledOnce();
    emit("keydown", { key: "Escape", preventDefault: vi.fn() });
    expect(closeUnderlying).toHaveBeenCalledOnce();
    cleanups.pop()!();
    expect(doc.body.style.overflow).toBe("auto");
    expect(trigger.focus).toHaveBeenCalledOnce();
  });

  it("does not move focus behind a top dialog when an underlying dialog unmounts", async () => {
    vi.useFakeTimers();
    const originalTrigger = { focus: vi.fn() };
    const field = { offsetParent: {}, focus: vi.fn() };
    vi.stubGlobal("document", { activeElement: originalTrigger, body: { dataset: {}, style: { overflow: "" } } });
    const container = { querySelector: () => null, querySelectorAll: () => [field], focus: vi.fn() } as unknown as HTMLElement;
    const { useDialogLifecycle } = await import("@/hooks/useDialogLifecycle");
    useDialogLifecycle(true, vi.fn(), { current: container });
    useDialogLifecycle(true, vi.fn(), { current: container });
    vi.runAllTimers();

    cleanups.shift()!();
    expect(originalTrigger.focus).not.toHaveBeenCalled();
    expect(document.body.style.overflow).toBe("hidden");
  });
});
