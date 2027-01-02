import { describe, it, expect, vi, afterEach } from "vitest";
import { NextResponse } from "next/server";
import { normalizeRbacRole, isAdminRole, isOperatorOrAdmin } from "@/config/rbac";
import { attachSessionCookie, clearSessionCookie } from "@/lib/auth/sessionCookie";
import { verifyAndConsumeRecoveryCode, hashRecoveryCode } from "@/lib/auth/recovery";
import { subscribeWorkspaceEvents } from "@/lib/events/subscribeWorkspaceEvents";

describe("Core Security, RBAC, Cookie & Recovery Helpers (100% Branch Coverage)", () => {
  const originalEnv = process.env;
  const originalWindow = globalThis.window;
  const originalDocument = globalThis.document;
  const originalLocalStorage = globalThis.localStorage;
  const originalEventSource = globalThis.EventSource;
  const originalFetch = globalThis.fetch;

  afterEach(() => {
    process.env = originalEnv;
    vi.restoreAllMocks();
    vi.resetModules();
    Object.defineProperty(globalThis, "window", { value: originalWindow, configurable: true, writable: true });
    Object.defineProperty(globalThis, "document", { value: originalDocument, configurable: true, writable: true });
    Object.defineProperty(globalThis, "localStorage", { value: originalLocalStorage, configurable: true, writable: true });
    Object.defineProperty(globalThis, "EventSource", { value: originalEventSource, configurable: true, writable: true });
    globalThis.fetch = originalFetch;
  });

  it("normalizes RBAC roles safely across valid, mixed-case, and invalid inputs", () => {
    expect(normalizeRbacRole("admin")).toBe("ADMIN");
    expect(normalizeRbacRole("OPERATOR")).toBe("OPERATOR");
    expect(normalizeRbacRole("auditor")).toBe("AUDITOR");
    expect(normalizeRbacRole("unknown")).toBe("AUDITOR");
    expect(normalizeRbacRole(null)).toBe("AUDITOR");
    expect(normalizeRbacRole(undefined)).toBe("AUDITOR");

    expect(isAdminRole("admin")).toBe(true);
    expect(isAdminRole("OPERATOR")).toBe(false);
    expect(isOperatorOrAdmin("ADMIN")).toBe(true);
    expect(isOperatorOrAdmin("operator")).toBe(true);
    expect(isOperatorOrAdmin("AUDITOR")).toBe(false);
  });

  it("configures Secure cookie flag dynamically across TLS, HTTP, malformed URL, and NODE_ENV contexts", () => {
    const httpsForwarded = new Request("http://localhost:3000/api/auth", {
      headers: { "x-forwarded-proto": "https, http" },
    });
    const res1 = NextResponse.json({ ok: true });
    attachSessionCookie(res1, "tok-1", httpsForwarded);
    expect(res1.headers.get("set-cookie")).toContain("Secure");

    const httpForwarded = new Request("https://proxy/api/auth", {
      headers: { "x-forwarded-proto": "http" },
    });
    const res2 = NextResponse.json({ ok: true });
    clearSessionCookie(res2, httpForwarded);
    expect(res2.headers.get("set-cookie")).not.toContain("Secure");

    const localhostReq = new Request("http://localhost:3000/login");
    const res3 = NextResponse.json({ ok: true });
    attachSessionCookie(res3, "tok-3", localhostReq);
    expect(res3.headers.get("set-cookie")).not.toContain("Secure");

    const httpsUrlReq = new Request("https://veydris.onrender.com/login");
    const res4 = NextResponse.json({ ok: true });
    attachSessionCookie(res4, "tok-4", httpsUrlReq);
    expect(res4.headers.get("set-cookie")).toContain("Secure");

    const malformedReq = { url: "://bad-url", headers: new Headers() } as unknown as Request;
    process.env = { ...originalEnv, NODE_ENV: "production" };
    const res5 = NextResponse.json({ ok: true });
    attachSessionCookie(res5, "tok-5", malformedReq);
    expect(res5.headers.get("set-cookie")).toContain("Secure");

    const res6 = NextResponse.json({ ok: true });
    clearSessionCookie(res6);
    expect(res6.headers.get("set-cookie")).toContain("Secure");
  });

  it("validates recovery code edge cases (null, invalid JSON, non-array, empty, length mismatch)", () => {
    expect(verifyAndConsumeRecoveryCode(null, "ABCD-EFGH").matched).toBe(false);
    expect(verifyAndConsumeRecoveryCode("{corrupt", "ABCD-EFGH").matched).toBe(false);
    expect(verifyAndConsumeRecoveryCode('{"not":"array"}', "ABCD-EFGH").matched).toBe(false);
    const stored = JSON.stringify([hashRecoveryCode("ABCD-1234"), hashRecoveryCode("WXYZ-5678")]);
    expect(verifyAndConsumeRecoveryCode(stored, "   ").matched).toBe(false);
    // Inject a non-64-char hash alongside a real one to cover length mismatch guard
    const mixed = JSON.stringify(["short", ...JSON.parse(stored)]);
    const hit = verifyAndConsumeRecoveryCode(mixed, "wxyz5678");
    expect(hit.matched).toBe(true);
    expect(JSON.parse(hit.remainingHashesJson!)).toHaveLength(2);
  });

  it("covers subscribeWorkspaceEvents across SSR, unnamed messages, malformed JSON, and EventSource throws", () => {
    // SSR early return
    Object.defineProperty(globalThis, "window", { value: undefined, configurable: true, writable: true });
    const noopUnsub = subscribeWorkspaceEvents(() => {});
    expect(() => noopUnsub()).not.toThrow();

    // Constructor throw path
    Object.defineProperty(globalThis, "window", { value: {}, configurable: true, writable: true });
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
    Object.defineProperty(globalThis, "EventSource", {
      value: class BrokenEs {
        constructor() {
          throw new Error("SSE disabled");
        }
      },
      configurable: true,
      writable: true,
    });
    const unsubBroken = subscribeWorkspaceEvents(() => {});
    expect(warnSpy).toHaveBeenCalled();
    unsubBroken();

    // Valid onmessage + malformed JSON + filtered out event type + close
    const listeners = new Map<string, (ev: MessageEvent) => void>();
    const closeSpy = vi.fn();
    let instanceRef: { onmessage: ((ev: MessageEvent) => void) | null } | null = null;
    Object.defineProperty(globalThis, "EventSource", {
      value: class MockEs {
        onmessage: ((ev: MessageEvent) => void) | null = null;
        constructor() {
          instanceRef = this;
        }
        addEventListener(name: string, fn: (ev: MessageEvent) => void) {
          listeners.set(name, fn);
        }
        close() {
          closeSpy();
        }
      },
      configurable: true,
      writable: true,
    });
    const cb = vi.fn();
    const unsub = subscribeWorkspaceEvents(cb, ["TARGET_UPDATED"]);
    instanceRef!.onmessage?.({ data: "not-json" } as MessageEvent);
    instanceRef!.onmessage?.({ data: JSON.stringify({ type: "OTHER_EVENT" }) } as MessageEvent);
    expect(cb).not.toHaveBeenCalled();
    instanceRef!.onmessage?.({ data: JSON.stringify({}) } as MessageEvent);
    expect(cb).toHaveBeenCalledTimes(1);
    listeners.get("target_updated")?.({ data: JSON.stringify({ type: "TARGET_UPDATED" }) } as MessageEvent);
    expect(cb).toHaveBeenCalledTimes(2);
    unsub();
    expect(closeSpy).toHaveBeenCalledTimes(1);
  });

  it("exercises runtimeBootstrap.ts & instrumentation.ts across production, strict missing env, and failure catches", async () => {
    process.env = {
      ...originalEnv,
      NODE_ENV: "production",
      NEXT_RUNTIME: "nodejs",
      STRICT_ENV_CHECK: "true",
      SESSION_SECRET: "",
      ENCRYPTION_KEY: "",
    };

    const startSchedulerDaemon = vi.fn().mockReturnValue({ started: true });
    const startAutonomousHeartbeat = vi.fn().mockReturnValue({ started: true });
    const reconcileOrphanedScanJobs = vi.fn().mockRejectedValue(new Error("DB lock"));
    const registerGracefulShutdown = vi.fn();
    const ensureTursoSchema = vi.fn().mockResolvedValue(undefined);

    vi.doMock("@/lib/scheduler/cronEngine", () => ({ startSchedulerDaemon }));
    vi.doMock("@/lib/services/autonomousHeartbeat", () => ({ startAutonomousHeartbeat }));
    vi.doMock("@/lib/services/lifecycleManager", () => ({ reconcileOrphanedScanJobs, registerGracefulShutdown }));
    vi.doMock("@/lib/db/prisma", () => ({ ensureTursoSchema }));

    const { register } = await import("@/instrumentation");
    await expect(register()).rejects.toThrow(/CRITICAL missing env vars/);

    // Now provide critical secrets, verify full daemon & lifecycle boot (including async catch branch)
    process.env = {
      ...originalEnv,
      NODE_ENV: "production",
      NEXT_RUNTIME: "nodejs",
      SESSION_SECRET: "secret-12345",
      ENCRYPTION_KEY: "enc-12345",
      STRICT_ENV_CHECK: "false",
    };
    await register();
    await new Promise((r) => setTimeout(r, 20));
    expect(startSchedulerDaemon).toHaveBeenCalledWith(60000);
    expect(startAutonomousHeartbeat).toHaveBeenCalled();
    expect(registerGracefulShutdown).toHaveBeenCalled();

    // Non-strict missing env warning path + failing imports
    vi.resetModules();
    process.env = { ...originalEnv, NODE_ENV: "development", SESSION_SECRET: "", ENCRYPTION_KEY: "" };
    vi.doMock("@/lib/scheduler/cronEngine", () => {
      throw new Error("Scheduler crash");
    });
    vi.doMock("@/lib/services/autonomousHeartbeat", () => {
      throw new Error("Heartbeat crash");
    });
    vi.doMock("@/lib/services/lifecycleManager", () => {
      throw new Error("Lifecycle crash");
    });
    const { bootstrapNodeRuntime } = await import("@/lib/services/runtimeBootstrap");
    await expect(bootstrapNodeRuntime()).resolves.toBeUndefined();
  });

  it("exercises useCurrentUser hook across cached storage, 200, 401, 500, abort, and event refresh", async () => {
    const cleanups: Array<() => void> = [];
    const states: Array<{ value: unknown; setter: (u: unknown) => void }> = [];

    vi.doMock("react", async () => {
      const actual = await vi.importActual<typeof import("react")>("react");
      return {
        ...actual,
        useState: (initial: unknown) => {
          const entry = {
            value: initial,
            setter: (next: unknown) => {
              entry.value = typeof next === "function" ? (next as (p: unknown) => unknown)(entry.value) : next;
            },
          };
          states.push(entry);
          return [entry.value, entry.setter];
        },
        useEffect: (fn: () => void | (() => void)) => {
          const cleanup = fn();
          if (typeof cleanup === "function") cleanups.push(cleanup);
        },
      };
    });

    const store = new Map<string, string>();
    store.set("veydris_user", JSON.stringify({ email: "cached@veydris.io", name: "Ada Lovelace", role: "ADMIN" }));
    Object.defineProperty(globalThis, "localStorage", {
      value: {
        getItem: (k: string) => store.get(k) ?? null,
        setItem: (k: string, v: string) => store.set(k, v),
        removeItem: (k: string) => store.delete(k),
      },
      configurable: true,
      writable: true,
    });
    const listeners = new Map<string, () => void>();
    Object.defineProperty(globalThis, "window", {
      value: {
        addEventListener: (ev: string, fn: () => void) => listeners.set(ev, fn),
        removeEventListener: (ev: string) => listeners.delete(ev),
      },
      configurable: true,
      writable: true,
    });

    globalThis.fetch = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            authenticated: true,
            publicRegistrationEnabled: true,
            user: { email: "live@veydris.io", role: "OPERATOR", workspaceId: "ws1", workspaceName: "WS1", plan: "PRO" },
          }),
          { status: 200 }
        )
      )
      .mockResolvedValueOnce(new Response(JSON.stringify({ error: "unauth" }), { status: 401 }))
      .mockResolvedValueOnce(new Response("err", { status: 500 }))
      .mockRejectedValueOnce(new Error("network down"));

    const { useCurrentUser } = await import("@/hooks/useCurrentUser");
    useCurrentUser();
    await new Promise((r) => setTimeout(r, 15));
    expect((states[0].value as { email: string; initials: string }).email).toBe("live@veydris.io");
    expect(states[0].value).toMatchObject({ loaded: true, verified: true });

    // 401 clears cached session
    listeners.get("veydris:session-updated")?.();
    await new Promise((r) => setTimeout(r, 15));
    expect(store.has("veydris_user")).toBe(false);

    // A transient error preserves the display cache but never verifies it.
    store.set("veydris_user", JSON.stringify({ email: "cached@veydris.io", role: "ADMIN", workspaceId: "cached-workspace" }));
    listeners.get("veydris:session-updated")?.();
    await new Promise((r) => setTimeout(r, 15));
    expect(states[0].value).toMatchObject({ loaded: true, verified: false, workspaceId: "cached-workspace" });

    // Network rejection branch + cleanup abort
    store.set("veydris_user", JSON.stringify({ role: "AUDITOR" })); // missing email branch
    listeners.get("veydris:session-updated")?.();
    await new Promise((r) => setTimeout(r, 15));
    cleanups.forEach((fn) => fn());
  });

  it("exercises useDialogLifecycle focus trapping, nested scroll lock, Escape close, and cleanup", async () => {
    const cleanups: Array<() => void> = [];
    vi.doMock("react", async () => {
      const actual = await vi.importActual<typeof import("react")>("react");
      return {
        ...actual,
        useRef: (init: unknown) => ({ current: init }),
        useEffect: (fn: () => void | (() => void)) => {
          const cleanup = fn();
          if (typeof cleanup === "function") cleanups.push(cleanup);
        },
      };
    });

    const firstEl = { offsetParent: {}, focus: vi.fn() };
    const lastEl = { offsetParent: {}, focus: vi.fn() };
    let currentActive: unknown = { focus: vi.fn() };
    const containerEl = {
      focus: vi.fn(),
      querySelector: () => null,
      querySelectorAll: () => [firstEl, lastEl],
    };
    const bodyDataset: Record<string, string> = {};
    const bodyStyle = { overflow: "auto" };

    Object.defineProperty(globalThis, "document", {
      value: {
        get activeElement() {
          return currentActive;
        },
        body: { dataset: bodyDataset, style: bodyStyle },
      },
      configurable: true,
      writable: true,
    });

    type KeyEvFn = (e: { key: string; shiftKey?: boolean; preventDefault: () => void }) => void;
    let keyHandler: KeyEvFn | null = null;
    Object.defineProperty(globalThis, "window", {
      value: {
        addEventListener: (ev: string, fn: KeyEvFn) => {
          if (ev === "keydown") keyHandler = fn;
        },
        removeEventListener: vi.fn(),
      },
      configurable: true,
      writable: true,
    });

    const { useDialogLifecycle } = await import("@/hooks/useDialogLifecycle");
    const onClose = vi.fn();
    useDialogLifecycle(false, onClose, { current: null });
    useDialogLifecycle(true, onClose, { current: containerEl as unknown as HTMLElement });
    await new Promise((r) => setTimeout(r, 15));
    expect(firstEl.focus).toHaveBeenCalled();

    const triggerKey = keyHandler as KeyEvFn | null;
    // Shift+Tab from first -> wraps to last; Tab from last -> wraps to first
    currentActive = firstEl;
    triggerKey?.({ key: "Tab", shiftKey: true, preventDefault: vi.fn() });
    expect(lastEl.focus).toHaveBeenCalled();

    currentActive = lastEl;
    triggerKey?.({ key: "Tab", shiftKey: false, preventDefault: vi.fn() });
    expect(firstEl.focus).toHaveBeenCalledTimes(2);

    // Escape closes modal
    triggerKey?.({ key: "Escape", preventDefault: vi.fn() });
    expect(onClose).toHaveBeenCalled();

    cleanups.forEach((fn) => fn());
    expect(bodyStyle.overflow).toBe("auto");
  });
});
