import { beforeEach, expect, it, vi } from "vitest";
import { GET, DELETE, PATCH } from "@/app/api/vulnerabilities/route";
import { FindingDispositionConflict } from "@/lib/remediation/findingDisposition";

const mocks = vi.hoisted(() => ({ auth: vi.fn(), query: vi.fn(), remove: vi.fn(), update: vi.fn(), broadcast: vi.fn() }));
vi.mock("@/lib/auth/rbac", () => ({ enforceRbac: mocks.auth }));
vi.mock("@/lib/audit/auditLogger", () => ({ recordAuditEvent: vi.fn() }));
vi.mock("@/lib/events/systemEventBus", () => ({ broadcastSystemEvent: mocks.broadcast }));
vi.mock("@/lib/repositories/targetRepository", () => ({ findTargetById: vi.fn() }));
vi.mock("@/lib/repositories/vulnerabilityRepository", () => ({
  createVulnerabilityAndRescore: vi.fn(), deleteVulnerabilityAndRescore: mocks.remove,
  queryVulnerabilities: mocks.query, updateVulnerabilityStatusAndRescore: mocks.update,
}));

const item = { id: "finding-1", targetName: "Catalog staging", title: 'Policy says "review"',
  severity: "LOW", cvssScore: 3.1, status: "IN_REVIEW", targetId: "catalog",
  affectedUrl: "https://catalog.example.test/", detectedAt: "2026-12-01T00:00:00Z",
  verificationStatus: "NOT_VERIFIED" };
const path = "https://workspace.example.test/api/vulnerabilities";

beforeEach(() => {
  vi.resetAllMocks();
  mocks.auth.mockResolvedValue({ allowed: true, auth: { workspaceId: "fixture-workspace", userEmail: "operator@example.test" } });
  mocks.query.mockResolvedValue({ items: [item], total: 1 });
});

it.each(["csv", "paginated", "default"])("keeps scoped finding records private in %s responses", async (format) => {
  const response = await GET(new Request(`${path}?format=${format}&targetId=catalog&page=2&limit=10`));
  expect(response.status).toBe(200);
  expect(response.headers.get("cache-control")).toBe("private, no-store");
  expect(mocks.query).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ workspaceId: "fixture-workspace", targetId: "catalog" }), 2, 10);
  if (format === "csv") {
    expect(response.headers.get("content-type")).toContain("text/csv");
    expect(await response.text()).toContain('"Policy says ""review"""');
  } else if (format === "paginated") {
    expect(await response.json()).toMatchObject({ items: [item], total: 1, page: 2, limit: 10 });
  } else {
    expect(response.headers.get("x-total-count")).toBe("1");
    expect(await response.json()).toEqual([item]);
  }
});

it("returns an explicit failed read when the repository is unavailable", async () => {
  mocks.query.mockRejectedValueOnce(new Error("Fixture DB offline"));
  const response = await GET(new Request(path));
  expect(response.status).toBe(500);
  expect(await response.json()).toEqual({ error: "Failed to fetch vulnerabilities" });
});

it("returns conflicts without publishing a finding status event", async () => {
  mocks.update.mockRejectedValueOnce(new FindingDispositionConflict());
  const response = await PATCH(new Request(path, { method: "PATCH", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ id: item.id, status: "RESOLVED" }) }));
  expect(response.status).toBe(409);
  expect(await response.json()).toEqual({ error: "Finding changed during review. Refresh and retry." });
  expect(mocks.broadcast).not.toHaveBeenCalled();
});

it("requires a finding identifier before deleting any workspace record", async () => {
  const response = await DELETE(new Request(`${path}?id=%20`, { method: "DELETE" }));
  expect(response.status).toBe(400);
  expect(mocks.remove).not.toHaveBeenCalled();
});
