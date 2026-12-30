import { beforeEach, expect, it, vi } from "vitest";
import { DELETE, GET, PATCH, POST } from "@/app/api/settings/team/route";

const mocks = vi.hoisted(() => ({ auth: vi.fn(), list: vi.fn(), mutate: vi.fn(), rename: vi.fn(), provision: vi.fn(), find: vi.fn() }));
vi.mock("@/lib/auth/rbac", () => ({ enforceRbac: mocks.auth }));
vi.mock("@/lib/repositories/userRepository", () => ({
  createPasswordResetTokenRecord: vi.fn(), findUserById: mocks.find, listWorkspaceUsers: mocks.list,
  provisionInvitedUserAtomic: mocks.provision, updateWorkspaceName: mocks.rename, mutateWorkspaceMember: mocks.mutate,
}));

const uri = "https://workspace.example.test/api/settings/team";
function request(method: string, body?: object, suffix = "") {
  return new Request(uri + suffix, { method,
    headers: { "Content-Type": "application/json", origin: new URL(uri).origin },
    body: body && JSON.stringify(body) });
}

beforeEach(() => {
  vi.resetAllMocks();
  mocks.auth.mockResolvedValue({ allowed: true, auth: { source: "internal_session", workspaceId: "fixture-workspace", userId: "admin", userEmail: "admin@example.test" } });
});

it("rejects a whitespace-only removal ID before any workspace mutation", async () => {
  const response = await DELETE(request("DELETE", undefined, "?id=%20"));
  expect(response.status).toBe(400);
  expect(await response.json()).toEqual({ error: "Member id is required" });
  expect(mocks.mutate).not.toHaveBeenCalled();
});

it("reports a write conflict without returning a stale membership list", async () => {
  mocks.mutate.mockRejectedValueOnce(Object.assign(new Error("Fixture conflict"), { code: "P2034" }));
  const response = await PATCH(request("PATCH", { userId: "member", action: "update_role", role: "AUDITOR" }));
  expect(response.status).toBe(409);
  expect(response.headers.get("cache-control")).toBe("private, no-store");
  expect(await response.json()).toEqual({ error: "Concurrent update. Refresh before retrying." });
  expect(mocks.list).not.toHaveBeenCalled();
});

it("keeps repository errors out of the team read response", async () => {
  mocks.list.mockRejectedValueOnce(new Error("Fixture repository error"));
  const response = await GET(request("GET"));
  expect(response.status).toBe(500);
  expect(await response.json()).toEqual({ error: "Failed to load workspace users" });
});

it("validates invitation roles before provisioning any record", async () => {
  const response = await POST(request("POST", { name: "Fixture Member", email: "member@example.test", role: "UNKNOWN_ROLE" }));
  expect(response.status).toBe(400);
  expect(await response.json()).toMatchObject({ error: expect.stringContaining("Invalid role") });
  expect(mocks.provision).not.toHaveBeenCalled();
});

it("rejects a blank workspace name without calling the repository", async () => {
  const response = await PATCH(request("PATCH", { action: "update_workspace", workspaceName: " " }));
  expect(response.status).toBe(400);
  expect(mocks.rename).not.toHaveBeenCalled();
});
