// @vitest-environment jsdom

import { createHash, webcrypto } from "node:crypto";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import SettingsPage from "@/app/dashboard/settings/page";
import { useCurrentUser } from "@/hooks/useCurrentUser";
import { stubWorkspaceFetch, workspaceSession as session } from "./fixtures/workspace-screen";

vi.mock("@/hooks/useCurrentUser", () => ({ useCurrentUser: vi.fn() }));
vi.mock("@/components/layout/TopHeader", () => ({ TopHeader: () => null }));

const owner = { id: "owner", name: session.name, email: session.email, role: "ADMIN", status: "Active", roleBadge: "", isCurrentUser: true };
const teammate = {
  id: "member", name: "Fixture Reviewer", email: "reviewer@example.test",
  role: "AUDITOR", status: "Active", roleBadge: "",
};
const fixedReads: Record<string, unknown> = {
  "/api/settings/rules": { rules: [] },
  "/api/settings/schedule": { frequency: "manual", configuredEnabled: false },
  "/api/settings/team": [owner, teammate],
  "/api/settings/webhook": { configuredEnabled: false, hasUrl: false, provider: null },
  "/api/settings/sonar": { config: { hasServer: true, hasToken: true, configuredAutoSync: true } },
  "/api/keys": [],
  "/api/auth/2fa": { totpEnabled: false },
};
let requests: ReturnType<typeof stubWorkspaceFetch> | undefined;

function settingsRequests(
  override: (url: URL, init: RequestInit) => Response | Promise<Response> | undefined = () => undefined,
) {
  requests = stubWorkspaceFetch((url, init) => {
    const response = override(url, init);
    if (response) return response;
    if (!init.method && Object.hasOwn(fixedReads, url.pathname)) return Response.json(fixedReads[url.pathname]);
  });
  return requests;
}

function change(label: string | RegExp, value: string) {
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
}

beforeEach(() => {
  localStorage.clear();
  requests = undefined;
  vi.mocked(useCurrentUser).mockReturnValue(session);
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  requests?.assertExpectedRequests();
});

describe("workspace settings and membership", () => {
  it("waits for session resolution before reading settings", () => {
    vi.mocked(useCurrentUser).mockReturnValue({ ...session, loaded: false });
    const network = settingsRequests();
    render(<SettingsPage />);
    expect(screen.getByRole("status").textContent).toContain("Loading workspace settings");
    expect(network.fetch).not.toHaveBeenCalled();
  });

  it.each(["OPERATOR", "AUDITOR"] as const)("keeps workspace security controls read-only for %s", async (role) => {
    vi.mocked(useCurrentUser).mockReturnValue({ ...session, role });
    const network = settingsRequests();
    render(<SettingsPage />);

    expect(await screen.findByText(teammate.email)).toBeTruthy();
    expect(screen.getByText("Admin Settings Locked")).toBeTruthy();
    expect((screen.getByRole("button", { name: "Save Organization Settings" }) as HTMLButtonElement).disabled).toBe(true);
    expect(screen.queryByRole("button", { name: "Generate API Key" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Invite Member" })).toBeNull();
    expect(screen.queryByLabelText(/Webhook Endpoint/)).toBeNull();
    expect(network.fetch.mock.calls.map(([path]) => path)).not.toContain("/api/keys");
    expect(network.fetch.mock.calls.some(([path]) => ["/api/settings/sonar", "/api/settings/webhook"].includes(path))).toBe(false);
    expect(network.writes()).toEqual([]);
  });

  it("updates the organization cache and session only after a confirmed save", async () => {
    let allowed = false;
    const network = settingsRequests((url, init) => {
      if (url.pathname === "/api/settings/team" && init.method === "PATCH") {
        return allowed ? Response.json({ workspace: { name: "Renamed Workspace" } })
          : Response.json({ error: "Workspace name was rejected." }, { status: 409 });
      }
    });
    const refreshed = vi.fn();
    window.addEventListener("veydris:session-updated", refreshed, { once: true });
    try {
      render(<SettingsPage />);
      await screen.findByText(teammate.email);
      change("Workspace / Organization Name", "Renamed Workspace");
      change("Primary Domain (Report Header)", "new.example.test");
      const submit = screen.getByRole("button", { name: "Save Organization Settings" });
      fireEvent.click(submit);
      expect((await screen.findByRole("alert")).textContent).toContain("Workspace name was rejected.");
      expect(localStorage.getItem("veydris_org_name")).toBeNull();
      expect(refreshed).not.toHaveBeenCalled();

      allowed = true;
      fireEvent.click(submit);
      expect(await screen.findByText("Organization profile updated!")).toBeTruthy();
      expect(localStorage.getItem("veydris_org_name")).toBe("Renamed Workspace");
      expect(localStorage.getItem("veydris_org_domain")).toBe("new.example.test");
      expect(refreshed).toHaveBeenCalledOnce();
      expect(network.writes()).toEqual(Array.from({ length: 2 }, () => ({
        url: "/api/settings/team", method: "PATCH",
        body: { action: "update_workspace", workspaceName: "Renamed Workspace" },
      })));
    } finally {
      window.removeEventListener("veydris:session-updated", refreshed);
    }
  });

  it("retains an invite draft after conflict and displays only the returned activation link after success", async () => {
    let allowed = false;
    const newMember = { ...teammate, id: "new", name: "New Reviewer", email: "new@example.test", role: "OPERATOR" };
    const activation = "/reset-password?token=fixture-invite";
    const network = settingsRequests((url, init) => {
      if (url.pathname === "/api/settings/team" && init.method === "POST") {
        return allowed ? Response.json({ members: [owner, teammate, newMember], inviteUrl: activation }, { status: 201 })
          : Response.json({ error: "This email is already registered." }, { status: 409 });
      }
    });
    render(<SettingsPage />);
    await screen.findByText(teammate.email);
    fireEvent.click(screen.getByRole("button", { name: "Invite Member" }));
    const form = within(screen.getByRole("dialog", { name: "Provision RBAC User Account" }));
    fireEvent.change(form.getByPlaceholderText("e.g. Rachel Adams"), { target: { value: "  New Reviewer  " } });
    const email = form.getByPlaceholderText("secops@yourcompany.com") as HTMLInputElement;
    fireEvent.change(email, { target: { value: newMember.email } });
    fireEvent.change(form.getByRole("combobox"), { target: { value: "OPERATOR" } });
    fireEvent.click(form.getByRole("button", { name: "Add Team Member" }));
    expect((await form.findByRole("alert")).textContent).toBe("This email is already registered.");
    expect(email.value).toBe(newMember.email);
    expect(screen.queryByText(/fixture-invite/)).toBeNull();

    allowed = true;
    fireEvent.click(form.getByRole("button", { name: "Add Team Member" }));
    expect(await screen.findByText(newMember.email)).toBeTruthy();
    expect(screen.getByText(window.location.origin + activation)).toBeTruthy();
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(localStorage.length).toBe(0);
    expect(network.writes().map(({ body }) => body)).toEqual(Array.from({ length: 2 }, () => ({
      name: newMember.name, email: newMember.email, role: newMember.role,
    })));
  });

  it("protects the current user's role and renders only accepted member role changes", async () => {
    let allowed = false;
    const network = settingsRequests((url, init) => {
      if (url.pathname === "/api/settings/team" && init.method === "PATCH") {
        return allowed ? Response.json({ members: [owner, { ...teammate, role: "OPERATOR" }] })
          : Response.json({ error: "Member changed. Refresh before retrying." }, { status: 409 });
      }
    });
    render(<SettingsPage />);
    await screen.findByText(teammate.email);
    const self = screen.getByLabelText(`Role for ${session.email}`) as HTMLSelectElement;
    expect(self.disabled).toBe(true);
    expect(screen.queryByRole("button", { name: `Delete user ${session.email}` })).toBeNull();
    const role = screen.getByLabelText(`Role for ${teammate.email}`) as HTMLSelectElement;
    fireEvent.change(role, { target: { value: "OPERATOR" } });
    expect(await screen.findByText("Member changed. Refresh before retrying.")).toBeTruthy();
    expect(role.value).toBe("AUDITOR");
    allowed = true;
    fireEvent.change(role, { target: { value: "OPERATOR" } });
    await waitFor(() => expect(role.value).toBe("OPERATOR"));
    expect(network.writes()).toHaveLength(2);
    expect(network.writes()[1]).toEqual({
      url: "/api/settings/team", method: "PATCH",
      body: { userId: teammate.id, action: "update_role", role: "OPERATOR" },
    });
  });
});

describe("credentials and saved integrations", () => {
  it("distinguishes an unavailable API key inventory from an empty one", async () => {
    settingsRequests((url) => {
      if (url.pathname === "/api/keys") return Response.json({ error: "Key inventory unavailable." }, { status: 503 });
    });
    render(<SettingsPage />);
    expect((await screen.findByRole("alert")).textContent).toContain("Key inventory unavailable.");
    expect(screen.queryByText(/No API key records returned/)).toBeNull();
  });

  it("aborts a prior workspace's key list and ignores its late result", async () => {
    const pending = Promise.withResolvers<Response>();
    const original = { id: "old-key", name: "Old workspace token", role: "AUDITOR", prefix: "old_", createdAt: "2026-01-01T00:00:00Z", lastUsed: "Never" };
    const current = { ...original, id: "new-key", name: "Current workspace token", prefix: "new_" };
    let reads = 0;
    const network = settingsRequests((url) => {
      if (url.pathname !== "/api/keys") return;
      reads += 1;
      return reads === 1 ? pending.promise : Response.json([current]);
    });
    const view = render(<SettingsPage />);
    await screen.findByText(teammate.email);
    const previous = network.fetch.mock.calls.find(([url]) => url === "/api/keys")?.[1]?.signal;
    expect(previous?.aborted).toBe(false);
    vi.mocked(useCurrentUser).mockReturnValue({ ...session, workspaceId: "workspace-b" });
    view.rerender(<SettingsPage />);
    expect(await screen.findByText(current.name)).toBeTruthy();
    expect(previous?.aborted).toBe(true);
    await act(async () => pending.resolve(Response.json([original])));
    expect(screen.queryByText(original.name)).toBeNull();
    expect(screen.getByText(current.name)).toBeTruthy();
  });

  it("issues one scoped key while creation is pending and strips its secret when dismissed", async () => {
    const pending = Promise.withResolvers<Response>();
    const token = "fixture-token-shown-once";
    const key = { id: "key-1", name: "CI/CD AUDITOR Token", role: "AUDITOR", prefix: "fixture-prefix", createdAt: "2026-01-01T00:00:00Z", lastUsed: "Never" };
    let keys: unknown[] = [];
    const network = settingsRequests((url, init) => {
      if (url.pathname === "/api/keys") {
        return init.method === "POST" ? pending.promise : Response.json(keys);
      }
    });
    render(<SettingsPage />);
    await screen.findByText(/No API key records returned/);
    change("API Key Role Scope", "AUDITOR");
    change("API Key Expiration", "30");
    const generate = screen.getByRole("button", { name: "Generate API Key" }) as HTMLButtonElement;
    fireEvent.click(generate);
    expect(generate.disabled).toBe(true);
    fireEvent.click(generate);
    expect(network.writes()).toEqual([{
      url: "/api/keys", method: "POST", body: { name: key.name, role: "AUDITOR", expiresInDays: 30 },
    }]);

    keys = [key];
    await act(async () => pending.resolve(Response.json({ name: key.name, token }, { status: 201 })));
    expect(await screen.findByText(token)).toBeTruthy();
    expect(screen.getByRole("button", { name: `Revoke token ${key.name}` })).toBeTruthy();
    expect(localStorage.length).toBe(0);
    fireEvent.click(screen.getByRole("button", { name: "Dismiss" }));
    expect(screen.queryByText(token)).toBeNull();
    expect(screen.getByText(/fixture-prefix/)).toBeTruthy();
  });

  it("requires a revoke confirmation and keeps denied keys visible", async () => {
    const key = { id: "key-to-revoke", name: "Fixture integration", role: "AUDITOR", prefix: "read_", createdAt: "2026-01-01T00:00:00Z", lastUsed: "Never" };
    let fail = true;
    let keys = [key];
    const network = settingsRequests((url, init) => {
      if (url.pathname !== "/api/keys") return;
      if (init.method !== "DELETE") return Response.json(keys);
      if (fail) return Response.json({ error: "Revocation denied." }, { status: 403 });
      keys = [];
      return Response.json({ success: true });
    });
    render(<SettingsPage />);
    const open = await screen.findByRole("button", { name: `Revoke token ${key.name}` });
    fireEvent.click(open);
    const dialog = within(screen.getByRole("dialog", { name: "Revoke API Access Token" }));
    fireEvent.click(dialog.getByRole("button", { name: "Cancel" }));
    expect(network.writes()).toEqual([]);

    fireEvent.click(open);
    const confirm = screen.getByRole("button", { name: "Revoke Token" });
    fireEvent.click(confirm);
    expect((await screen.findByRole("alert")).textContent).toContain("Revocation denied.");
    expect(screen.getByText(key.name)).toBeTruthy();
    fail = false;
    fireEvent.click(confirm);
    expect(await screen.findByText(/No API key records returned/)).toBeTruthy();
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(network.writes().map(({ url, method }) => [url, method])).toEqual(
      Array.from({ length: 2 }, () => [`/api/keys?id=${key.id}`, "DELETE"]),
    );
  });

  it("previews webhook metadata locally, persists only a successful preference, and clears a saved endpoint", async () => {
    let reject = true;
    const network = settingsRequests((url, init) => {
      if (url.pathname !== "/api/settings/webhook" || init.method !== "POST") return;
      if (reject) return Response.json({ error: "Preference rejected." }, { status: 409 });
      const body = JSON.parse(String(init.body));
      return Response.json({ configuredEnabled: body.enabled, hasUrl: body.url !== "", provider: "Custom" });
    });
    render(<SettingsPage />);
    await screen.findByText("On (not active)");
    const endpoint = screen.getByLabelText(/Webhook Endpoint/) as HTMLInputElement;
    change(/Webhook Endpoint/, "https://notifications.example.test/fixture");
    fireEvent.click(screen.getByText(/Preview sample Custom payload/));
    expect(screen.getByText(/No request sent/)).toBeTruthy();
    expect(network.writes()).toEqual([]);

    fireEvent.click(screen.getByRole("button", { name: "Saved preference: off" }));
    expect(await screen.findByText("Preference rejected.")).toBeTruthy();
    expect(endpoint.value).toBe("https://notifications.example.test/fixture");
    expect(screen.getByRole("button", { name: "Saved preference: off" })).toBeTruthy();

    reject = false;
    fireEvent.click(screen.getByRole("button", { name: "Saved preference: off" }));
    expect(await screen.findByText("Preference saved. Delivery remains paused.")).toBeTruthy();
    expect(endpoint.value).toBe("");
    expect(screen.getByRole("button", { name: "Saved preference: on" })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Clear saved endpoint" }));
    await waitFor(() => expect((screen.getByRole("button", { name: "Clear saved endpoint" }) as HTMLButtonElement).disabled).toBe(true));
    expect(network.writes().map(({ url, body }) => [url, body])).toEqual([
      ["/api/settings/webhook", { enabled: true, url: "https://notifications.example.test/fixture" }],
      ["/api/settings/webhook", { enabled: true, url: "https://notifications.example.test/fixture" }],
      ["/api/settings/webhook", { enabled: false, url: "" }],
    ]);
  });

  it("carries the current-password requirement through active MFA rotation and clears the seed on success", async () => {
    const authSeed = "synthetic-pending-seed";
    let allowed = false;
    const network = settingsRequests((url, init) => {
      if (url.pathname !== "/api/auth/2fa") return;
      if (url.searchParams.has("status")) return Response.json({ totpEnabled: true, remainingRecoveryCodes: 1 });
      if (init.method !== "POST") return Response.json({ secret: authSeed, otpauthUri: "otpauth://totp/test-fixture" });
      return allowed ? Response.json({ success: true, recoveryCodes: ["FIXTURE-ONE", "FIXTURE-TWO"] })
        : Response.json({ error: "Verification code rejected." }, { status: 400 });
    });
    render(<SettingsPage />);
    await screen.findByText("1 backup codes left");
    fireEvent.click(screen.getByRole("button", { name: "Enroll 2FA Authenticator" }));
    expect(await screen.findByText(authSeed)).toBeTruthy();
    const currentPassword = screen.getByLabelText(/Current Account Password/) as HTMLInputElement;
    expect(currentPassword.required).toBe(true);
    fireEvent.change(currentPassword, { target: { value: "fixture-account-password" } });
    change("6-digit authenticator verification code", "123456");
    fireEvent.click(screen.getByRole("button", { name: "Verify & Activate 2FA" }));
    expect(await screen.findByText("Verification code rejected.")).toBeTruthy();
    expect(screen.queryByText("FIXTURE-ONE")).toBeNull();

    allowed = true;
    fireEvent.click(screen.getByRole("button", { name: "Verify & Activate 2FA" }));
    expect(await screen.findByText("FIXTURE-ONE")).toBeTruthy();
    expect(screen.getByText("2 backup codes left")).toBeTruthy();
    expect(screen.queryByText(authSeed)).toBeNull();
    expect(screen.queryByLabelText(/Current Account Password/)).toBeNull();
    expect(network.writes().map(({ body }) => body)).toEqual(Array.from({ length: 2 }, () => ({
      email: session.email, secret: authSeed, token: "123456", currentPassword: "fixture-account-password",
    })));
    expect(localStorage.length).toBe(0);
  });

  it("inspects a workspace snapshot locally and rejects a modified record", async () => {
    const network = settingsRequests();
    vi.stubGlobal("crypto", webcrypto);
    const payload = { schemaVersion: 2, data: { targets: [{ id: "target-fixture" }] }, counts: { targets: 1 } };
    const checksum = createHash("sha256").update(JSON.stringify(payload)).digest("hex");
    render(<SettingsPage />);
    await screen.findByText(teammate.email);
    const input = screen.getByLabelText("Choose JSON record snapshot to inspect");
    const inspect = (text: string) => fireEvent.change(input, { target: { files: [new File([text], "snapshot.json")] } });

    inspect(JSON.stringify({ ...payload, checksum }));
    expect(await screen.findByText(/Checksum matched.*targets: 1.*No data changed/)).toBeTruthy();
    inspect(JSON.stringify({ ...payload, data: { targets: [] }, checksum }));
    expect(await screen.findByText(/Backup checksum mismatch/)).toBeTruthy();
    expect(screen.queryByText(/Checksum matched/)).toBeNull();
    expect(network.fetch.mock.calls.some(([path]) => path.startsWith("/api/backup"))).toBe(false);
    expect(network.writes()).toEqual([]);
  });
});
