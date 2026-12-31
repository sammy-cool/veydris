import { beforeEach, expect, it, vi } from "vitest";
import { GET, POST, PATCH, DELETE } from "@/app/api/targets/route";
import { TARGET_HEALTH_PAUSED } from "@/lib/domain/targetAssessment";

const repo = vi.hoisted(() => ({
  listTargetsWithSummary: vi.fn(),
  findTargetByUrl: vi.fn(),
  findTargetById: vi.fn(),
  createAuditedTargetRecord: vi.fn(),
  deleteTargetById: vi.fn(),
}));
const broadcast = vi.hoisted(() => vi.fn());
vi.mock("@/lib/auth/rbac", () => ({
  enforceRbac: async () => ({ allowed: true, auth: { workspaceId: "workspace-a", keyName: "Inventory Key" } }),
}));
vi.mock("@/lib/repositories/targetRepository", () => repo);
vi.mock("@/lib/events/systemEventBus", () => ({ broadcastSystemEvent: broadcast }));
vi.mock("@/lib/logger", () => ({ logger: { error: vi.fn() } }));

const endpoint = "https://workspace.example.test/api/targets";
const target = { id: "catalog-id", name: "Catalog", url: "https://catalog.example.test/" };

function request(method: string, body: Record<string, unknown>, query = "") {
  return new Request(endpoint + query, {
    method, body: JSON.stringify(body), headers: { "Content-Type": "application/json" },
  });
}

beforeEach(() => { vi.resetAllMocks(); });

it("bounds inventory pagination and prevents client caching", async () => {
  repo.listTargetsWithSummary.mockResolvedValueOnce({ total: 501, items: [target] });
  const response = await GET(new Request(endpoint + "?format=paginated&page=invalid&limit=500"));
  expect(response.headers.get("Cache-Control")).toBe("private, no-store");
  expect(repo.listTargetsWithSummary).toHaveBeenCalledWith(1, 250, "workspace-a");
  expect(await response.json()).toEqual({ total: 501, items: [target], page: 1, limit: 250, totalPages: 3 });
});

it("reports inventory failure without leaking repository details", async () => {
  repo.listTargetsWithSummary.mockRejectedValueOnce(new Error("fixture connection failure"));
  const response = await GET(new Request(endpoint));
  expect(response.status).toBe(500);
  expect(await response.json()).toEqual({ error: "Failed to fetch targets" });
});

it.each([
  [{ code: "P2002" }, 409, "Target with this URL is already registered in your workspace."],
  [new Error("fixture write failure"), 500, "Failed to create target"],
])("suppresses creation events on a failed write with status %s", async (error, status, message) => {
  repo.findTargetByUrl.mockResolvedValueOnce(null);
  repo.createAuditedTargetRecord.mockRejectedValueOnce(error);
  const response = await POST(request("POST", { name: target.name, url: target.url }));
  expect(response.status).toBe(status);
  expect(await response.json()).toEqual({ error: message });
  expect(repo.createAuditedTargetRecord).toHaveBeenCalledWith(
    expect.objectContaining({ workspaceId: "workspace-a", url: target.url }), "Inventory Key",
  );
  expect(broadcast).not.toHaveBeenCalled();
});

it("recognizes a registered target with a padded ID and keeps health checks paused", async () => {
  repo.findTargetById.mockResolvedValueOnce(target);
  const response = await PATCH(request("PATCH", { id: " catalog-id " }));
  expect(response.status).toBe(409);
  expect(await response.json()).toEqual({ error: TARGET_HEALTH_PAUSED, status: "PAUSED" });
  expect(repo.findTargetById).toHaveBeenCalledWith(target.id, "workspace-a");
  expect(broadcast).not.toHaveBeenCalled();
});

it("rejects empty health identifiers before reading the repository", async () => {
  expect((await PATCH(request("PATCH", { id: "  " }))).status).toBe(400);
  expect(repo.findTargetById).not.toHaveBeenCalled();
});

it("distinguishes missing records from paused checks", async () => {
  repo.findTargetById.mockResolvedValueOnce(null);
  const response = await PATCH(request("PATCH", { id: target.id }));
  expect(response.status).toBe(404);
  expect(await response.json()).toEqual({ error: "Target not found" });
});

it.each(["?id=%20catalog-id%20", ""])("normalizes the query or legacy body ID before deletion [%s]", async (query) => {
  const response = await DELETE(request("DELETE", { id: query ? "other" : " catalog-id " }, query));
  expect(response.status).toBe(200);
  expect(repo.deleteTargetById).toHaveBeenCalledWith(target.id, "workspace-a", "Inventory Key");
  expect(broadcast).toHaveBeenCalledWith("TARGET_UPDATED", { action: "DELETED", targetId: target.id }, "workspace-a");
});

it("rejects a whitespace query ID even if the body names a target", async () => {
  const response = await DELETE(request("DELETE", { id: target.id }, "?id=%20"));
  expect(response.status).toBe(400);
  expect(repo.deleteTargetById).not.toHaveBeenCalled();
  expect(broadcast).not.toHaveBeenCalled();
});

it("does not announce an unconfirmed deletion", async () => {
  repo.deleteTargetById.mockRejectedValueOnce(new Error("fixture write failure"));
  const response = await DELETE(request("DELETE", { id: target.id }));
  expect(response.status).toBe(500);
  expect(await response.json()).toEqual({ error: "Failed to delete target" });
  expect(broadcast).not.toHaveBeenCalled();
});

it("rejects offsets outside the database range before querying inventory", async () => {
  const response = await GET(new Request(endpoint + "?page=2147483647&limit=250"));
  expect(response.status).toBe(400);
  expect(repo.listTargetsWithSummary).not.toHaveBeenCalled();
});
