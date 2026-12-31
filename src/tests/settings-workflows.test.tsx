// @vitest-environment jsdom

import { observeNavigation } from "./fixtures/observe-navigation";
import { createHash, webcrypto } from "node:crypto";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import SettingsPage from "@/app/dashboard/settings/page";
import { useCurrentUser } from "@/hooks/useCurrentUser";
import { captureWorkspaceDownload, stubWorkspaceFetch, workspaceSession as session } from "./fixtures/workspace-screen";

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

describe("saved preferences and account administration", () => {
  it("keeps the saved schedule visible until the manual-only preference is confirmed", async () => {
    const pending = Promise.withResolvers<Response>();
    let attempt = 0;
    const api = settingsRequests((url, init) => {
      if (url.pathname !== "/api/settings/schedule") return;
      if (!init.method) return Response.json({ frequency: "manual", configuredFrequency: "weekly", configuredEnabled: true });
      if (init.method === "POST") {
        attempt += 1;
        return attempt === 1 ? pending.promise : Response.json({ configuredEnabled: false });
      }
    });
    render(<SettingsPage />);
    const saved = await screen.findByText(/Saved preference: weekly/);
    const manual = screen.getByRole<HTMLButtonElement>("button", { name: "Set manual only" });
    fireEvent.click(manual);
    expect(saved.textContent).toContain("Saved preference: weekly");
    expect(manual.disabled).toBe(true);
    expect(screen.queryByText("Manual-only preference saved.")).toBeNull();

    await act(async () => pending.resolve(new Response(null, { status: 503 })));
    expect(await screen.findByText("Failed to save scan schedule (HTTP 503).")).toBeTruthy();
    expect(saved.textContent).toContain("Saved preference: weekly");
    expect(manual.disabled).toBe(false);

    fireEvent.click(manual);
    await screen.findByText("Manual-only preference saved.");
    expect(saved.textContent).toContain("Saved preference: Manual only");
    expect(manual.disabled).toBe(true);
    expect(api.writes()).toEqual(Array.from({ length: 2 }, () => ({
      url: "/api/settings/schedule", method: "POST", body: { frequency: "manual", enabled: false },
    })));
  });

  it("keeps external Sonar settings read-only and displays the saved presence flags", async () => {
    const api = settingsRequests((url) => {
      if (url.pathname === "/api/settings/sonar") {
        return Response.json({ config: { hasServer: false, hasToken: false, configuredAutoSync: false } });
      }
    });
    render(<SettingsPage />);
    const card = (await screen.findByText("Saved auto-sync preference")).closest("dl")!;
    expect(within(card).getAllByText("Not configured")).toHaveLength(2);
    expect(within(card).getByText("Off")).toBeTruthy();
    expect(screen.getByText(/Connection tests, configuration changes and automatic ingestion are paused/)).toBeTruthy();
    expect(api.writes()).toEqual([]);
  });

  it("shows a failed Sonar settings read without inventing configuration flags", async () => {
    settingsRequests((url) => {
      if (url.pathname === "/api/settings/sonar") return Response.json({ error: "Sonar settings unavailable." }, { status: 503 });
    });
    render(<SettingsPage />);
    expect(await screen.findByText("Sonar settings unavailable.")).toBeTruthy();
    expect(screen.getByText("Sonar integration")).toBeTruthy();
    expect(screen.queryByText("Saved auto-sync preference")).toBeNull();
  });

  it("uses confirmed member state when suspending and reactivating an account", async () => {
    const api = settingsRequests((url, init) => {
      if (url.pathname === "/api/settings/team" && init.method === "PATCH") {
        const { disabled } = JSON.parse(String(init.body));
        return Response.json({ members: [owner, { ...teammate, disabled, status: disabled ? "Suspended" : "Active" }] });
      }
    });
    render(<SettingsPage />);
    const row = (await screen.findByText(teammate.email)).closest("tr")!;
    fireEvent.click(within(row).getByRole("button", { name: "Suspend" }));
    await within(row).findByText("Suspended");
    fireEvent.click(within(row).getByRole("button", { name: "Activate" }));
    await within(row).findByText("Active");
    expect(within(row).getByRole("button", { name: "Suspend" })).toBeTruthy();
    expect(api.writes().map(({ body }) => body)).toEqual([true, false].map((disabled) => ({
      userId: teammate.id, action: "toggle_disabled", disabled,
    })));
  });

  it("clears a displayed password reset link when the next team action starts", async () => {
    const pending = Promise.withResolvers<Response>();
    const resetUrl = "/reset-password?token=fixture-reset";
    const api = settingsRequests((url, init) => {
      if (url.pathname !== "/api/settings/team" || init.method !== "PATCH") return;
      const payload = JSON.parse(String(init.body));
      return payload.action === "create_reset_link"
        ? Response.json({ resetUrl, email: teammate.email })
        : pending.promise;
    });
    render(<SettingsPage />);
    await screen.findByText(teammate.email);
    fireEvent.click(screen.getByRole("button", { name: `Issue password reset link for ${teammate.email}` }));
    const link = await screen.findByText(new URL(resetUrl, window.location.origin).href);
    expect(link).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: `Revoke sessions for ${teammate.email}` }));
    expect(screen.queryByText(new URL(resetUrl, window.location.origin).href)).toBeNull();
    await act(async () => pending.resolve(Response.json({ members: [owner, teammate] })));
    expect(await screen.findByText("All active sessions revoked for user.")).toBeTruthy();
    expect(api.writes().map(({ body }) => body)).toEqual([
      { userId: teammate.id, action: "create_reset_link" },
      { userId: teammate.id, action: "revoke_sessions" },
    ]);
  });

  it("keeps a denied removal visible and uses the returned membership after a successful retry", async () => {
    let allowRemoval = false;
    const api = settingsRequests((url, init) => {
      if (url.pathname === "/api/settings/team" && init.method === "DELETE") {
        return allowRemoval ? Response.json({ members: [owner] }) : Response.json({ error: "Removal denied." }, { status: 409 });
      }
    });
    render(<SettingsPage />);
    await screen.findByText(teammate.email);
    const remove = screen.getByRole("button", { name: `Delete user ${teammate.email}` });
    fireEvent.click(remove);
    await screen.findByText("Removal denied.");
    expect(screen.getByText(teammate.email)).toBeTruthy();
    allowRemoval = true;
    fireEvent.click(remove);
    await waitFor(() => expect(screen.queryByText(teammate.email)).toBeNull());
    expect(screen.queryByText("Removal denied.")).toBeNull();
    expect(api.writes()).toEqual(Array.from({ length: 2 }, () => ({
      url: "/api/settings/team?id=member", method: "DELETE",
    })));
  });

  it("retains the local session when signing out all devices is rejected", async () => {
    const api = settingsRequests((url, init) => {
      if (url.pathname === "/api/auth/session" && init.method === "DELETE") {
        return Response.json({ error: "Session revocation unavailable." }, { status: 503 });
      }
    });
    localStorage.setItem("veydris_user", "fixture-user");
    render(<SettingsPage />);
    fireEvent.click(screen.getByRole("button", { name: "Sign Out All Devices" }));
    await screen.findByText("Session revocation unavailable.");
    expect(localStorage.getItem("veydris_user")).toBe("fixture-user");
    expect(screen.getByRole<HTMLButtonElement>("button", { name: "Sign Out All Devices" }).disabled).toBe(false);
    expect(api.writes()).toEqual([{ url: "/api/auth/session?all=true", method: "DELETE" }]);
  });
});

const headerPolicy = {
  id: "fixture-policy", enabled: true, name: "Require permissions policy",
  description: "Record whether the response includes the policy header", severity: "HIGH",
  matchType: "header_missing", targetHeader: "permissions-policy", pattern: "",
  remediation: "Set the Permissions-Policy response header.",
};

describe("custom policy configuration", () => {
  it("keeps the draft when creation is rejected and renders the server's confirmed policy after retry", async () => {
    let allow = false;
    const api = settingsRequests((url, init) => {
      if (url.pathname === "/api/settings/rules" && init.method === "POST") {
        return allow ? Response.json({ rules: [headerPolicy] })
          : Response.json({ error: "Policy already exists." }, { status: 409 });
      }
    });
    render(<SettingsPage />);
    await screen.findByText(/No custom rules configured/);
    fireEvent.click(screen.getByRole("button", { name: "Create Rule" }));
    const dialog = within(screen.getByRole("dialog", { name: "Create Custom Security Rule" }));
    const name = dialog.getByPlaceholderText(/Mandatory X-Enterprise/);
    fireEvent.change(name, { target: { value: headerPolicy.name } });
    fireEvent.change(dialog.getByPlaceholderText(/Explain the security rationale/), { target: { value: headerPolicy.description } });
    fireEvent.change(dialog.getByPlaceholderText(/x-frame-options/), { target: { value: headerPolicy.targetHeader } });
    fireEvent.change(dialog.getByPlaceholderText(/Recommended developer fix/), { target: { value: headerPolicy.remediation } });
    expect(dialog.queryByPlaceholderText(/wildcard/)).toBeNull();
    fireEvent.click(dialog.getByRole("button", { name: "Save & Activate Rule" }));
    expect((await dialog.findByRole("alert")).textContent).toBe("Policy already exists.");
    expect(dialog.getByDisplayValue(headerPolicy.name)).toBe(name);

    allow = true;
    fireEvent.click(dialog.getByRole("button", { name: "Save & Activate Rule" }));
    const row = (await screen.findByText(headerPolicy.name)).closest("tr")!;
    expect(within(row).getByRole("button", { name: "Active" })).toBeTruthy();
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(api.writes()).toHaveLength(2);
    const policy = {
      name: headerPolicy.name, description: headerPolicy.description, severity: "HIGH",
      matchType: "header_missing", targetHeader: "permissions-policy", pattern: "",
      remediation: headerPolicy.remediation,
    };
    expect(api.writes().map(({ body }) => body)).toEqual([
      { action: "create", rule: policy }, { action: "create", rule: policy },
    ]);
  });

  it("restores a policy after a denied toggle or removal and removes it after confirmation", async () => {
    let allow = false;
    const api = settingsRequests((url, init) => {
      if (url.pathname !== "/api/settings/rules") return;
      if (!init.method) return Response.json({ rules: [headerPolicy] });
      return allow ? Response.json({ rules: [] }) : Response.json({ error: "Policy update denied." }, { status: 409 });
    });
    render(<SettingsPage />);
    const row = (await screen.findByText(headerPolicy.name)).closest("tr")!;
    fireEvent.click(within(row).getByRole("button", { name: "Active" }));
    expect(within(row).getByRole("button", { name: "Disabled" })).toBeTruthy();
    await screen.findByText("Policy update denied.");
    expect(within(row).getByRole("button", { name: "Active" })).toBeTruthy();

    const removeName = `Delete rule ${headerPolicy.name}`;
    fireEvent.click(screen.getByRole("button", { name: removeName }));
    await screen.findByText("Policy update denied.");
    expect(screen.getByRole("button", { name: removeName })).toBeTruthy();
    allow = true;
    fireEvent.click(screen.getByRole("button", { name: removeName }));
    await screen.findByText(/No custom rules configured/);
    await waitFor(() => expect(api.writes()).toHaveLength(3));
    expect(screen.queryByText("Policy update denied.")).toBeNull();
    expect(api.writes().map(({ body }) => body)).toEqual(["toggle", "delete", "delete"].map((action) => ({
      action, ruleId: headerPolicy.id,
    })));
  });
});

describe("credential copy feedback and workspace member reads", () => {
  it("confirms a new token was copied only after the clipboard accepts it", async () => {
    const token = "fixture-token-only";
    const writeText = vi.fn<(text: string) => Promise<void>>().mockRejectedValueOnce(new Error("Clipboard denied")).mockResolvedValueOnce(undefined);
    vi.stubGlobal("navigator", { clipboard: { writeText } });
    settingsRequests((url, init) => {
      if (url.pathname === "/api/keys" && init.method === "POST") {
        return Response.json({ token, name: "Fixture automation key" }, { status: 201 });
      }
    });
    render(<SettingsPage />);
    await screen.findByText(/No API key records returned/);
    fireEvent.click(screen.getByRole("button", { name: "Generate API Key" }));
    const copy = await screen.findByRole("button", { name: "Copy Token" });
    await act(async () => fireEvent.click(copy));
    expect(screen.queryByRole("button", { name: "Copied!" })).toBeNull();
    expect(screen.getByRole("button", { name: "Copy Token" })).toBeTruthy();
    fireEvent.click(copy);
    expect(await screen.findByRole("button", { name: "Copied!" })).toBeTruthy();
    expect(writeText.mock.calls).toEqual([[token], [token]]);
    expect(localStorage.getItem(token)).toBeNull();
  });

  it("confirms the authenticator seed copy and downloads only the returned recovery codes", async () => {
    const seed = "SYNTHETIC-PENDING-SEED";
    const recoveryCodes = ["FIXTURE-CODE-A", "FIXTURE-CODE-B"];
    const writeText = vi.fn<(text: string) => Promise<void>>().mockRejectedValueOnce(new Error("Clipboard denied")).mockResolvedValue(undefined);
    vi.stubGlobal("navigator", { clipboard: { writeText } });
    const { create, filenames } = captureWorkspaceDownload();
    const api = settingsRequests((url, init) => {
      if (url.pathname !== "/api/auth/2fa" || url.searchParams.has("status")) return;
      if (init.method === "POST") return Response.json({ success: true, recoveryCodes });
      return Response.json({ secret: seed, otpauthUri: "otpauth://totp/test-fixture" });
    });
    render(<SettingsPage />);
    fireEvent.click(screen.getByRole("button", { name: "Enroll 2FA Authenticator" }));
    const copy = await screen.findByRole("button", { name: "Copy" });
    await act(async () => fireEvent.click(copy));
    expect(screen.queryByRole("button", { name: "Copied" })).toBeNull();
    fireEvent.click(copy);
    expect(await screen.findByRole("button", { name: "Copied" })).toBeTruthy();
    change("6-digit authenticator verification code", "123456");
    fireEvent.click(screen.getByRole("button", { name: "Verify & Activate 2FA" }));
    expect(await screen.findByText("FIXTURE-CODE-A")).toBeTruthy();
    expect(screen.queryByText(seed)).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: "Copy Codes" }));
    fireEvent.click(screen.getByRole("button", { name: "Download .txt" }));
    expect(writeText.mock.calls).toEqual([[seed], [seed], [recoveryCodes.join("\n")]]);
    expect(filenames).toEqual(["veydris-2fa-recovery-codes.txt"]);
    expect(await create.mock.calls[0][0].text()).toBe(recoveryCodes.join("\n"));
    expect(api.writes().map(({ body }) => body)).toEqual([{ email: session.email, secret: seed, token: "123456" }]);
  });

  it.each([
    { status: 503, label: "Workspace member records unavailable. Refresh to retry." },
    { status: 200, label: /No registered workspace accounts found/ },
  ])("distinguishes unavailable and empty member reads (HTTP $status)", async ({ status, label }) => {
    const api = settingsRequests((url) => {
      if (url.pathname === "/api/settings/team") return status === 200 ? Response.json([]) : new Response(null, { status });
    });
    render(<SettingsPage />);
    expect(await screen.findByText(label)).toBeTruthy();
    expect(screen.queryByText(teammate.email)).toBeNull();
    expect(api.writes()).toEqual([]);
  });
});

describe("stored policy and recovery settings", () => {
  it.each([
    [503, { error: "Fixture rules unavailable." }],
    [200, { rules: null }],
  ] as const)("distinguishes an unavailable policy inventory from an empty one (HTTP %s)", async (status, payload) => {
    const api = settingsRequests((url) => {
      if (url.pathname === "/api/settings/rules") return Response.json(payload, { status });
    });
    render(<SettingsPage />);
    expect(await screen.findByText("Custom policy records unavailable. Refresh to retry.")).toBeTruthy();
    expect(screen.queryByText(/No custom rules configured/)).toBeNull();
    expect(api.writes()).toEqual([]);
  });

  it("keeps a saved schedule and retries after a network failure", async () => {
    let available = false;
    const api = settingsRequests((url, init) => {
      if (url.pathname !== "/api/settings/schedule") return;
      if (!init.method) return Response.json({ frequency: "manual", configuredFrequency: "daily", configuredEnabled: true });
      return available ? Response.json({ configuredEnabled: false }) : Promise.reject(new Error("Offline"));
    });
    render(<SettingsPage />);
    await screen.findByText(/Saved preference: daily/);
    const manual = screen.getByRole("button", { name: "Set manual only" });
    fireEvent.click(manual);
    await screen.findByText("Network error while saving scan schedule.");
    expect(screen.getByText(/Saved preference: daily/)).toBeTruthy();
    available = true;
    fireEvent.click(manual);
    expect(await screen.findByText("Manual-only preference saved.")).toBeTruthy();
    expect(api.writes()).toHaveLength(2);
  });

  it("rejects an oversized snapshot before reading it and keeps the operation local", async () => {
    const api = settingsRequests();
    render(<SettingsPage />);
    const file = new File(["fixture"], "records.json", { type: "application/json" });
    Object.defineProperty(file, "size", { value: 5 * 1024 * 1024 + 1 });
    const read = vi.spyOn(file, "text");
    fireEvent.change(screen.getByLabelText("Choose JSON record snapshot to inspect"), { target: { files: [file] } });
    expect(await screen.findByText(/Snapshot exceeds 5 MiB/)).toBeTruthy();
    expect(read).not.toHaveBeenCalled();
    expect(api.writes()).toEqual([]);
  });
});

describe("API key request lifetime", () => {
  it("aborts issuance and skips the follow-up inventory read after a workspace change", async () => {
    const pending = Promise.withResolvers<Response>();
    const api = settingsRequests((url, init) => {
      if (url.pathname !== "/api/keys") return;
      if (init.method === "POST") return pending.promise;
      return Response.json([]);
    });
    const view = render(<SettingsPage />);
    await screen.findByText(/No API key records returned/);
    fireEvent.click(screen.getByRole("button", { name: "Generate API Key" }));
    const signal = api.fetch.mock.calls.find(([, init]) => init?.method === "POST")?.[1]?.signal;
    const workspace = { ...session, workspaceId: "another-workspace", workspaceName: "New workspace" };
    vi.mocked(useCurrentUser).mockReturnValue(workspace);
    view.rerender(<SettingsPage />);
    await screen.findByText(/No API key records returned/);
    expect(signal?.aborted).toBe(true);
    const reads = () => api.fetch.mock.calls.filter(([url, init]) => url === "/api/keys" && !init?.method).length;
    const previousReads = reads();
    await act(async () => pending.resolve(Response.json({ name: "Old token", token: "fixture-old-token" })));
    expect(screen.queryByText("fixture-old-token")).toBeNull();
    expect(reads()).toBe(previousReads);
  });

  it("keeps one revocation in flight per confirmation and reloads the inventory once", async () => {
    const pending = Promise.withResolvers<Response>();
    const key = { id: "key-fixture", name: "Fixture read-only token", role: "AUDITOR", prefix: "fixture", createdAt: "2026-01-01", lastUsed: "Never" };
    let revoked = false;
    const api = settingsRequests((url, init) => {
      if (url.pathname !== "/api/keys") return;
      if (init.method === "DELETE") return pending.promise;
      return Response.json(revoked ? [] : [key]);
    });
    render(<SettingsPage />);
    fireEvent.click(await screen.findByRole("button", { name: `Revoke token ${key.name}` }));
    const confirm = within(screen.getByRole("dialog", { name: "Revoke API Access Token" })).getByRole<HTMLButtonElement>("button", { name: "Revoke Token" });
    fireEvent.click(confirm);
    expect(confirm.disabled).toBe(true);
    fireEvent.click(confirm);
    expect(api.writes()).toEqual([{ url: "/api/keys?id=key-fixture", method: "DELETE" }]);
    revoked = true;
    await act(async () => pending.resolve(Response.json({ success: true })));
    expect(await screen.findByText(/No API key records returned/)).toBeTruthy();
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(api.fetch.mock.calls.filter(([url, init]) => url === "/api/keys" && !init?.method)).toHaveLength(2);
  });

  it("reports a rejected issuance without showing a one-time token or refreshing inventory", async () => {
    const api = settingsRequests((url, init) => {
      if (url.pathname === "/api/keys" && init.method === "POST") return new Response(null, { status: 503 });
    });
    render(<SettingsPage />);
    await screen.findByText(/No API key records returned/);
    fireEvent.click(screen.getByRole("button", { name: "Generate API Key" }));
    expect(await screen.findByText("Failed to create API token (HTTP 503).")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Copy Token" })).toBeNull();
    expect(api.fetch.mock.calls.filter(([url, init]) => url === "/api/keys" && !init?.method)).toHaveLength(1);
  });
});

describe("workspace readiness and local profile cache", () => {
  it("does not read settings while an authenticated response lacks a workspace", () => {
    const api = settingsRequests();
    vi.mocked(useCurrentUser).mockReturnValue({ ...session, workspaceId: undefined });
    render(<SettingsPage />);
    expect(screen.getByRole("alert").textContent).toContain("Workspace context unavailable");
    expect(api.fetch).not.toHaveBeenCalled();
  });

  it("saves the server profile even if optional browser cache reads and writes are blocked", async () => {
    vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => { throw new DOMException("Storage disabled", "SecurityError"); });
    const write = vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => { throw new DOMException("Storage disabled", "SecurityError"); });
    const api = settingsRequests((url, init) => {
      if (url.pathname === "/api/settings/team" && init.method === "PATCH") return Response.json({ workspace: { name: "Updated fixture team" } });
    });
    render(<SettingsPage />);
    await screen.findByText(teammate.email);
    change("Workspace / Organization Name", "Updated fixture team");
    fireEvent.click(screen.getByRole("button", { name: "Save Organization Settings" }));
    expect(await screen.findByText("Organization profile updated!")).toBeTruthy();
    expect(screen.queryByText("Network error while saving workspace profile.")).toBeNull();
    expect(write).toHaveBeenCalledWith("veydris_org_name", "Updated fixture team");
    expect(api.writes().map(({ body }) => body)).toEqual([{ action: "update_workspace", workspaceName: "Updated fixture team" }]);
  });

  it("distinguishes a rejected webhook settings read from an empty saved preference", async () => {
    const api = settingsRequests((url) => {
      if (url.pathname === "/api/settings/webhook") return Response.json({ error: "Webhook records temporarily unavailable." }, { status: 503 });
    });
    render(<SettingsPage />);
    expect(await screen.findByText("Webhook records temporarily unavailable.")).toBeTruthy();
    expect(api.writes()).toEqual([]);
  });
});

describe("Settings read cancellation and failure states", () => {
  it.each([
    "/api/settings/team", "/api/settings/schedule", "/api/settings/webhook", "/api/settings/sonar",
  ])("discards the old workspace's %s response before reading it", async endpoint => {
    const pending = Promise.withResolvers<Response>();
    let isOldWorkspace = true;
    const api = settingsRequests((url, init) => {
      if (url.pathname === endpoint && !init.method && isOldWorkspace) return pending.promise;
    });
    const view = render(<SettingsPage />);
    const signal = api.fetch.mock.calls.find(([url]) => url === endpoint)?.[1]?.signal;
    isOldWorkspace = false;
    vi.mocked(useCurrentUser).mockReturnValue({ ...session, workspaceId: "next-workspace", workspaceName: "Next workspace" });
    view.rerender(<SettingsPage />);
    await screen.findByText(teammate.email);
    expect(signal?.aborted).toBe(true);
    const response = Response.json({ error: "Old workspace fixture" }, { status: 503 });
    const decode = vi.spyOn(response, "json");
    await act(async () => pending.resolve(response));
    expect(decode).not.toHaveBeenCalled();
    expect(screen.queryByText("Old workspace fixture")).toBeNull();
  });

  it.each([
    ["/api/settings/team", "Network error while loading workspace members."],
    ["/api/settings/schedule", "Network error while loading scan schedule."],
    ["/api/settings/webhook", "Network error while loading webhook settings."],
    ["/api/settings/sonar", "Network error loading Sonar configuration."],
    ["/api/keys", "Network error while loading API keys."],
    ["/api/settings/rules", "Network error while fetching custom security rules."],
  ])("reports the live %s read error without sending a write", async (endpoint, message) => {
    const api = settingsRequests((url, init) => {
      if (url.pathname === endpoint && !init.method) return Promise.reject(new Error("Fixture offline"));
    });
    render(<SettingsPage />);
    expect(await screen.findByText(message)).toBeTruthy();
    expect(api.writes()).toEqual([]);
  });
});

describe("settings request failures", () => {
  it.each([
    ["/api/settings/rules", "Failed to fetch custom security rules (HTTP 503)."],
    ["/api/settings/schedule", "Failed to load scan schedule (HTTP 503)."],
  ])("surfaces a non-JSON error from %s and clears it on dismissal", async (path, message) => {
    const api = settingsRequests(url => url.pathname === path ? new Response("unavailable", { status: 503 }) : undefined);
    render(<SettingsPage />);
    await screen.findByText(message);
    const alert = within(screen.getByRole("alert"));
    fireEvent.click(alert.getByRole("button", { name: "Dismiss" }));
    expect(screen.queryByText(message)).toBeNull();
    expect(api.writes()).toEqual([]);
  });

  it.each(["toggle", "delete"] as const)("restores the recorded rule after a network error during %s", async (action) => {
    const api = settingsRequests((url, init) => {
      if (url.pathname !== "/api/settings/rules") return;
      if (!init.method) return Response.json({ rules: [headerPolicy] });
      return Promise.reject(new TypeError("Disconnected"));
    });
    render(<SettingsPage />);
    const row = (await screen.findByText(headerPolicy.name)).closest("tr")!;
    const actionLabel = action === "toggle" ? "Active" : `Delete rule ${headerPolicy.name}`;
    fireEvent.click(within(row).getByRole("button", { name: actionLabel }));
    await screen.findByText(`Network error while ${action === "toggle" ? "toggling" : "deleting"} custom rule.`);
    const restored = screen.getByText(headerPolicy.name).closest("tr")!;
    expect(within(restored).getByRole("button", { name: "Active" })).toBeTruthy();
    expect(api.writes()).toEqual([{ url: "/api/settings/rules", method: "POST", body: { action, ruleId: headerPolicy.id } }]);
  });

  it("keeps a status rule draft when the server returns an unusable confirmation", async () => {
    const api = settingsRequests((url, init) => {
      if (url.pathname === "/api/settings/rules" && init.method === "POST") {
        return Response.json({ rules: null }, { status: 201 });
      }
    });
    render(<SettingsPage />);
    await screen.findByText(/No custom rules configured/);
    fireEvent.click(screen.getByRole("button", { name: "Create Rule" }));
    const form = within(screen.getByRole("dialog", { name: "Create Custom Security Rule" }));
    const name = form.getByPlaceholderText(/Mandatory X-Enterprise/);
    fireEvent.change(name, { target: { value: "Unexpected catalog status" } });
    const [severity, matcher] = form.getAllByRole("combobox");
    fireEvent.change(severity, { target: { value: "MEDIUM" } });
    fireEvent.change(matcher, { target: { value: "status_code_equals" } });
    expect(form.queryByPlaceholderText(/x-frame-options/)).toBeNull();
    const pattern = form.getByPlaceholderText("e.g., 500");
    fireEvent.change(pattern, { target: { value: "203" } });
    fireEvent.click(form.getByRole("button", { name: "Save & Activate Rule" }));
    await act(async () => {});

    expect(screen.getByRole("dialog", { name: "Create Custom Security Rule" })).toBeTruthy();
    expect(form.getByRole("alert").textContent).toBe("Creation outcome unknown. Refresh custom policy records before retrying.");
    expect(form.getByDisplayValue("203")).toBe(pattern);
    expect(api.writes()[0].body).toEqual({
      action: "create", rule: {
        name: "Unexpected catalog status", description: "", severity: "MEDIUM",
        matchType: "status_code_equals", targetHeader: "", pattern: "203", remediation: "",
      },
    });
    fireEvent.click(form.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("keeps the invite draft when the provisioning request loses its response", async () => {
    const api = settingsRequests((url, init) => {
      if (url.pathname === "/api/settings/team" && init.method === "POST") {
        return Promise.reject(new TypeError("Disconnected"));
      }
    });
    render(<SettingsPage />);
    await screen.findByText(teammate.email);
    fireEvent.click(screen.getByRole("button", { name: "Invite Member" }));
    const form = within(screen.getByRole("dialog", { name: "Provision RBAC User Account" }));
    fireEvent.change(form.getByPlaceholderText("e.g. Rachel Adams"), { target: { value: "New Reviewer" } });
    fireEvent.change(form.getByPlaceholderText("secops@yourcompany.com"), { target: { value: "new@example.test" } });
    fireEvent.click(form.getByRole("button", { name: "Add Team Member" }));
    expect((await form.findByRole("alert")).textContent).toBe("Provisioning outcome unknown. Refresh member records before retrying.");
    expect(form.getByDisplayValue("new@example.test")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Copy Link" })).toBeNull();
    expect(api.writes()).toHaveLength(1);
  });
});

describe("account settings feedback", () => {
  it("announces an enrollment refusal as an error even when the response contains success wording", async () => {
    const message = "Enrollment was not activated. Retry when the service recovers.";
    settingsRequests(url => {
      if (url.pathname === "/api/auth/2fa" && !url.searchParams.has("status")) {
        return Response.json({ error: message }, { status: 503 });
      }
    });
    render(<SettingsPage />);
    fireEvent.click(screen.getByRole("button", { name: "Enroll 2FA Authenticator" }));
    expect((await screen.findByRole("alert")).textContent).toBe(message);
    expect(screen.getByText("Not Enrolled")).toBeTruthy();
    expect(screen.queryByText(/Save Seed Key/)).toBeNull();
  });

  it("aborts an enrollment response when the workspace changes before reading its body", async () => {
    const pending = Promise.withResolvers<Response>();
    const previous = Response.json({ secret: "old-workspace-seed", otpauthUri: "otpauth://totp/fixture" });
    const decode = vi.spyOn(previous, "json");
    const api = settingsRequests(url => {
      if (url.pathname === "/api/auth/2fa" && !url.searchParams.has("status")) return pending.promise;
    });
    const view = render(<SettingsPage />);
    await screen.findByText(teammate.email);
    fireEvent.click(screen.getByRole("button", { name: "Enroll 2FA Authenticator" }));
    const signal = api.fetch.mock.calls.find(([path]) => path.startsWith("/api/auth/2fa?email="))?.[1]?.signal;
    vi.mocked(useCurrentUser).mockReturnValue({ ...session, workspaceId: "workspace-b" });
    view.rerender(<SettingsPage />);
    await act(() => pending.resolve(previous));
    expect(signal?.aborted).toBe(true);
    expect(decode).not.toHaveBeenCalled();
    expect(screen.queryByText("old-workspace-seed")).toBeNull();
  });

  it("copies only the API key prefix from the recorded inventory", async () => {
    const key = { id: "automation-key", name: "Read-only automation", role: "AUDITOR", prefix: "fixture_prefix", createdAt: "2026-01-01", lastUsed: "Never" };
    const writeText = vi.fn<(text: string) => Promise<void>>().mockResolvedValue(undefined);
    vi.stubGlobal("navigator", { clipboard: { writeText } });
    const api = settingsRequests(url => url.pathname === "/api/keys" ? Response.json([key]) : undefined);
    render(<SettingsPage />);
    const copy = await screen.findByRole("button", { name: `Copy key prefix for ${key.name}` });
    await act(async () => fireEvent.click(copy));
    expect(writeText).toHaveBeenCalledExactlyOnceWith(key.prefix);
    expect(api.writes()).toEqual([]);
  });

  it.each([
    ["Role", "Update", "PATCH"],
    ["Delete", "Removal", "DELETE"],
  ])("retains membership after a disconnected %s request", async (action, notice, method) => {
    const api = settingsRequests((url, init) => {
      if (url.pathname === "/api/settings/team" && init.method === method) {
        return Promise.reject(new TypeError("Disconnected"));
      }
    });
    render(<SettingsPage />);
    await screen.findByText(teammate.email);
    if (action === "Role") change(`Role for ${teammate.email}`, "OPERATOR");
    else fireEvent.click(screen.getByRole("button", { name: `Delete user ${teammate.email}` }));
    expect(await screen.findByText(`${notice} outcome unknown. Refresh member records before retrying.`)).toBeTruthy();
    expect(screen.getByLabelText<HTMLSelectElement>(`Role for ${teammate.email}`).value).toBe("AUDITOR");
    expect(api.writes()).toHaveLength(1);
    fireEvent.click(screen.getByRole("button", { name: "Dismiss" }));
    expect(screen.queryByText(/outcome unknown/)).toBeNull();
  });
});

describe("settings write recovery", () => {
  it.each(["invalid-confirmation", "network-failure"] as const)("keeps the webhook draft and saved metadata after %s", async (mode) => {
    const api = settingsRequests((url, init) => {
      if (url.pathname !== "/api/settings/webhook") return;
      if (!init.method) return Response.json({ configuredEnabled: true, hasUrl: true, provider: "Custom" });
      return mode === "invalid-confirmation"
        ? Response.json({ success: true })
        : Promise.reject(new Error("Fixture webhook connection lost"));
    });
    render(<SettingsPage />);
    await screen.findByRole("button", { name: "Saved preference: on" });
    const endpoint = screen.getByLabelText<HTMLInputElement>(/Webhook Endpoint/);
    const draft = "https://new-notifications.example.test/events";
    change(/Webhook Endpoint/, draft);
    fireEvent.click(screen.getByRole("button", { name: "Save preference" }));
    const message = mode === "invalid-confirmation"
      ? "Save outcome unknown. Refresh saved webhook settings before retrying."
      : "Network error: Fixture webhook connection lost";
    expect(await screen.findByText(message)).toBeTruthy();
    expect(endpoint.value).toBe(draft);
    expect(screen.getByRole("button", { name: "Saved preference: on" })).toBeTruthy();
    expect(screen.getByRole<HTMLButtonElement>("button", { name: "Clear saved endpoint" }).disabled).toBe(false);
    expect(api.writes()).toEqual([{ url: "/api/settings/webhook", method: "POST", body: { url: draft, enabled: true } }]);
  });

  it("preserves the key inventory after losing the creation response", async () => {
    const key = { id: "prior-key", name: "Saved integration", role: "AUDITOR", prefix: "saved_", createdAt: "2026-01-01", lastUsed: "Never" };
    const api = settingsRequests((url, init) => {
      if (url.pathname !== "/api/keys") return;
      return init.method === "POST" ? Promise.reject(new Error("Disconnected")) : Response.json([key]);
    });
    render(<SettingsPage />);
    await screen.findByText(key.name);
    fireEvent.click(screen.getByRole("button", { name: "Generate API Key" }));
    expect(await screen.findByText("Creation outcome unknown. Refresh the key inventory before retrying.")).toBeTruthy();
    expect(screen.getByText(key.name)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Copy Token" })).toBeNull();
    expect(api.fetch.mock.calls.filter(([path]) => path === "/api/keys")).toHaveLength(2);
  });

  it("preserves the key and dismisses a failed revocation confirmation on Escape", async () => {
    const key = { id: "retained-key", name: "Fixture CI Integration", role: "AUDITOR", prefix: "fixture_", createdAt: "2026-01-01", lastUsed: "Never" };
    const api = settingsRequests((url, init) => {
      if (url.pathname !== "/api/keys") return;
      return init.method === "DELETE" ? Promise.reject(new Error("Disconnected")) : Response.json([key]);
    });
    render(<SettingsPage />);
    fireEvent.click(await screen.findByRole("button", { name: `Revoke token ${key.name}` }));
    const confirmation = screen.getByRole("dialog", { name: "Revoke API Access Token" });
    const revoke = within(confirmation).getByRole("button", { name: "Revoke Token" });
    fireEvent.click(revoke);
    expect(await screen.findByText("Network error revoking API key.")).toBeTruthy();
    fireEvent.keyDown(revoke, { key: "Escape" });
    expect(screen.queryByRole("dialog", { name: "Revoke API Access Token" })).toBeNull();
    expect(screen.getByText(key.name)).toBeTruthy();
    expect(api.writes()).toEqual([{ url: "/api/keys?id=retained-key", method: "DELETE" }]);
  });
});

describe("workspace profile confirmation", () => {
  it.each(["lost response", "incomplete response"])("preserves the existing browser cache after a %s", async (mode) => {
    const network = settingsRequests((url, init) => {
      if (url.pathname === "/api/settings/team" && init.method === "PATCH") {
        return mode === "lost response" ? Promise.reject(new Error("Disconnected")) : Response.json({ success: true });
      }
    });
    localStorage.setItem("veydris_org_name", "Previously recorded name");
    const refreshed = vi.fn();
    window.addEventListener("veydris:session-updated", refreshed);
    try {
      render(<SettingsPage />);
      await screen.findByText(teammate.email);
      change("Workspace / Organization Name", "Edited workspace name");
      fireEvent.click(screen.getByRole("button", { name: "Save Organization Settings" }));
      const message = mode === "lost response" ? "Network error while saving workspace profile."
        : "Save outcome unknown. Refresh the workspace profile before retrying.";
      expect(await screen.findByText(message)).toBeTruthy();
      expect(screen.getByDisplayValue("Edited workspace name")).toBeTruthy();
      expect(localStorage.getItem("veydris_org_name")).toBe("Previously recorded name");
      expect(refreshed).not.toHaveBeenCalled();
      expect(network.writes()).toHaveLength(1);
    } finally {
      window.removeEventListener("veydris:session-updated", refreshed);
    }
  });

  it("caches the confirmed workspace name and expires the save message", async () => {
    const result = Promise.withResolvers<Response>();
    settingsRequests((url, init) => {
      if (url.pathname === "/api/settings/team" && init.method === "PATCH") return result.promise;
    });
    render(<SettingsPage />);
    await screen.findByText(teammate.email);
    change("Workspace / Organization Name", "Draft workspace name");
    vi.useFakeTimers();
    try {
      fireEvent.click(screen.getByRole("button", { name: "Save Organization Settings" }));
      await act(() => result.resolve(Response.json({ workspace: { name: "Confirmed workspace name" } })));
      expect(localStorage.getItem("veydris_org_name")).toBe("Confirmed workspace name");
      expect(screen.getByDisplayValue("Confirmed workspace name")).toBeTruthy();
      expect(screen.getByText("Organization profile updated!")).toBeTruthy();
      await act(() => vi.advanceTimersByTimeAsync(2_501));
      expect(screen.queryByText("Organization profile updated!")).toBeNull();
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("session and authenticator interruptions", () => {
  it("keeps the cached session when revocation disconnects and permits a retry", async () => {
    const api = settingsRequests((url, init) => {
      if (url.pathname === "/api/auth/session" && init.method === "DELETE") return Promise.reject(new Error("Disconnected"));
    });
    localStorage.setItem("veydris_user", "recorded-session");
    render(<SettingsPage />);
    await screen.findByText(teammate.email);
    const button = screen.getByRole<HTMLButtonElement>("button", { name: "Sign Out All Devices" });
    fireEvent.click(button);
    expect(await screen.findByText("Network error revoking sessions.")).toBeTruthy();
    expect(localStorage.getItem("veydris_user")).toBe("recorded-session");
    expect(button.disabled).toBe(false);
    expect(api.writes()).toEqual([{ url: "/api/auth/session?all=true", method: "DELETE" }]);
  });

  it("keeps server-confirmed revocation successful when the optional cache is blocked", async () => {
    const response = Promise.withResolvers<Response>();
    const clear = vi.spyOn(Storage.prototype, "removeItem").mockImplementation(() => {
      throw new DOMException("Storage blocked", "SecurityError");
    });
    settingsRequests((url, init) => {
      if (url.pathname === "/api/auth/session" && init.method === "DELETE") return response.promise;
    });
    render(<SettingsPage />);
    await screen.findByText(teammate.email);
    const button = screen.getByRole<HTMLButtonElement>("button", { name: "Sign Out All Devices" });
    fireEvent.click(button);
    await act(() => response.resolve(new Response(null, { status: 204 })));
    expect(clear).toHaveBeenCalledWith("veydris_user");
    expect(screen.queryByText("Network error revoking sessions.")).toBeNull();
    expect(button.disabled).toBe(false);
  });

  it("surfaces a disconnected enrollment and leaves the account available for retry", async () => {
    settingsRequests(url => {
      if (url.pathname === "/api/auth/2fa" && !url.searchParams.has("status")) {
        return Promise.reject(new Error("Enrollment service disconnected."));
      }
    });
    render(<SettingsPage />);
    await screen.findByText(teammate.email);
    fireEvent.click(screen.getByRole("button", { name: "Enroll 2FA Authenticator" }));
    expect((await screen.findByRole("alert")).textContent).toBe("Enrollment service disconnected.");
    expect(screen.getByText("Not Enrolled")).toBeTruthy();
    expect(screen.getByRole<HTMLButtonElement>("button", { name: "Enroll 2FA Authenticator" }).disabled).toBe(false);
  });
});

it.each(["Cancel", "Escape"])("dismisses a rejected invitation via %s while preserving the draft", async (via) => {
  const api = settingsRequests((url, init) => {
    if (url.pathname === "/api/settings/team" && init.method === "POST") {
      return Response.json({ error: "The fixture invitation was refused." }, { status: 409 });
    }
  });
  render(<SettingsPage />);
  await screen.findByText(teammate.email);
  const invite = screen.getByRole("button", { name: "Invite Member" });
  fireEvent.click(invite);
  const form = within(screen.getByRole("dialog", { name: "Provision RBAC User Account" }));
  fireEvent.change(form.getByPlaceholderText("e.g. Rachel Adams"), { target: { value: "Fixture Reviewer" } });
  const email = form.getByPlaceholderText("secops@yourcompany.com");
  fireEvent.change(email, { target: { value: "draft@example.test" } });
  fireEvent.click(form.getByRole("button", { name: "Add Team Member" }));
  await form.findByRole("alert");
  if (via === "Cancel") fireEvent.click(form.getByRole("button", { name: via }));
  else fireEvent.keyDown(email, { key: via });
  expect(screen.queryByRole("dialog")).toBeNull();
  fireEvent.click(invite);
  expect(screen.getByDisplayValue("draft@example.test")).toBeTruthy();
  expect(screen.queryByText("The fixture invitation was refused.")).toBeNull();
  expect(api.writes()).toHaveLength(1);
});

it("keeps the authenticator confirmation recoverable after the verification connection closes", async () => {
  const api = settingsRequests((url, init) => {
    if (url.pathname !== "/api/auth/2fa" || url.searchParams.has("status")) return;
    if (init.method === "POST") return Promise.reject(new Error("Fixture verification disconnected."));
    return Response.json({ secret: "synthetic-test-seed", otpauthUri: "otpauth://totp/fixture" });
  });
  render(<SettingsPage />);
  await screen.findByText(teammate.email);
  fireEvent.click(screen.getByRole("button", { name: "Enroll 2FA Authenticator" }));
  await screen.findByText("synthetic-test-seed");
  const confirm = screen.getByRole<HTMLButtonElement>("button", { name: "Verify & Activate 2FA" });
  const field = confirm.closest("form")!.querySelector("input")!;
  fireEvent.change(field, { target: { value: "123456" } });
  fireEvent.click(confirm);
  expect((await screen.findByRole("alert")).textContent).toBe("Fixture verification disconnected.");
  expect(screen.getByText("synthetic-test-seed")).toBeTruthy();
  expect(confirm.disabled).toBe(false);
  expect(api.writes()).toHaveLength(1);
});

it("copies the confirmed invitation link and share text without copying a password", async () => {
  const activation = "/reset-password?token=local-fixture-invitation";
  const writeText = vi.fn<(value: string) => Promise<void>>().mockResolvedValue(undefined);
  vi.stubGlobal("navigator", { clipboard: { writeText } });
  const api = settingsRequests((url, init) => {
    if (url.pathname === "/api/settings/team" && init.method === "POST") {
      return Response.json({ members: [owner, teammate], inviteUrl: activation }, { status: 201 });
    }
  });
  render(<SettingsPage />);
  await screen.findByText(teammate.email);
  fireEvent.click(screen.getByRole("button", { name: "Invite Member" }));
  const form = within(screen.getByRole("dialog", { name: "Provision RBAC User Account" }));
  fireEvent.change(form.getByPlaceholderText("e.g. Rachel Adams"), { target: { value: "Fixture Reviewer" } });
  fireEvent.change(form.getByPlaceholderText("secops@yourcompany.com"), { target: { value: "new@example.test" } });
  fireEvent.click(form.getByRole("button", { name: "Add Team Member" }));
  fireEvent.click(await screen.findByRole("button", { name: "Copy Link" }));
  fireEvent.click(screen.getByRole("button", { name: "Copy Invite Message" }));
  const link = new URL(activation, window.location.origin).href;
  expect(writeText.mock.calls[0]).toEqual([link]);
  expect(writeText.mock.calls[1][0]).toContain(link);
  expect(writeText.mock.calls[1][0]).toContain("AUDITOR");
  expect(api.writes()).toHaveLength(1);
  expect(api.writes()[0].body).not.toHaveProperty("password");
});

it.each(["/api/settings/team", "/api/settings/schedule", "/api/settings/rules", "/api/keys", "/api/settings/webhook"])(
  "returns to sign-in without a write when %s reports session expiry", async path => {
    const assign = observeNavigation();
    const api = settingsRequests(url => url.pathname === path ? new Response(null, { status: 401 }) : undefined);
    render(<SettingsPage />);
    await waitFor(() => expect(assign).toHaveBeenCalledWith("/login"));
    expect(assign).toHaveBeenCalledTimes(1);
    expect(api.writes()).toEqual([]);
  },
);
