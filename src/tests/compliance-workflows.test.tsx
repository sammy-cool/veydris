// @vitest-environment jsdom

import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import CompliancePage from "@/app/dashboard/compliance/page";
import { useCurrentUser } from "@/hooks/useCurrentUser";
import { evaluateCompliance, type ComplianceFinding } from "@/lib/compliance/complianceEngine";
import { captureWorkspaceDownload, stubWorkspaceFetch, workspaceSession as session } from "./fixtures/workspace-screen";

vi.mock("@/hooks/useCurrentUser", () => ({ useCurrentUser: vi.fn() }));
vi.mock("@/components/layout/TopHeader", () => ({ TopHeader: () => null }));

const record: ComplianceFinding = {
  id: "header-review", title: "Recorded transport configuration review", severity: "HIGH",
  status: "OPEN", cvssScore: 6.1, cweId: "CWE-319", affectedUrl: "https://catalog.example.test",
};

function review(findings: ComplianceFinding[]) {
  const frameworks = evaluateCompliance(findings);
  const totals = Object.values(frameworks);
  return {
    overallReadiness: null, totalReviewRequired: totals.reduce((n, f) => n + f.reviewRequiredCount, 0),
    totalNotAssessed: totals.reduce((n, f) => n + f.notAssessedCount, 0),
    totalControls: totals.reduce((n, f) => n + f.totalControls, 0), findingsReviewed: findings.length,
    findingLimit: 5000, evaluatedAt: "2026-12-01T00:00:00Z", frameworks,
  };
}

let api: ReturnType<typeof stubWorkspaceFetch> | undefined;

function requests(response: () => Response | Promise<Response>) {
  api = stubWorkspaceFetch((url, init) => {
    if (url.pathname === "/api/compliance" && !init.method) return response();
  });
  return api;
}

function exportButton() {
  return screen.getByRole<HTMLButtonElement>("button", { name: "Export review (.json)" });
}

beforeEach(() => {
  api = undefined;
  vi.mocked(useCurrentUser).mockReturnValue(session);
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  api?.assertExpectedRequests();
});

it("switches framework reviews and exports the recorded evidence without claiming readiness", async () => {
  const snapshot = review([record]);
  requests(() => Response.json(snapshot));
  const { create, revoke, filenames } = captureWorkspaceDownload();
  render(<CompliancePage />);
  await screen.findByText(/Reviewed 1 stored finding records/);
  const tablist = within(screen.getByRole("tablist", { name: "Compliance frameworks" }));
  expect(tablist.getByRole("tab", { name: /SOC 2 Type II/, selected: true })).toBeTruthy();

  const linked = Object.values(snapshot.frameworks).find(
    framework => framework.controls.some(control => control.linkedVulnerabilities.some(item => item.id === record.id)),
  );
  expect(linked).toBeDefined();
  const linkedTab = { SOC2: /SOC 2/, ISO27001: /ISO\/IEC/, PCIDSS: /PCI DSS/, HIPAA: /HIPAA/ }[linked!.framework];
  fireEvent.click(tablist.getByRole("tab", { name: linkedTab }));
  const linkedRow = within(screen.getAllByRole("row").find(row => row.textContent?.includes(record.title))!);
  expect(linkedRow.getByText("Review required")).toBeTruthy();
  expect(within(screen.getByRole("table")).getAllByText("Not assessed").length).toBeGreaterThan(0);
  expect(screen.getByText("No control verification")).toBeTruthy();
  fireEvent.click(exportButton());
  expect(filenames).toEqual([expect.stringMatching(/^veydris-control-review-\d+\.json$/)]);
  expect(JSON.parse(await create.mock.calls[0][0].text())).toEqual(snapshot);
  expect(revoke).toHaveBeenCalledWith("blob:fixture-export");
});

it("distinguishes a failed refresh from a confirmed empty review", async () => {
  let available = false;
  requests(() => available ? Response.json(review([])) : Response.json({ error: "Review service unavailable." }, { status: 503 }));
  render(<CompliancePage />);
  expect((await screen.findByRole("alert")).textContent).toContain("Review service unavailable.");
  expect(exportButton().disabled).toBe(true);
  expect(screen.queryByRole("table")).toBeNull();
  available = true;
  fireEvent.click(screen.getByRole("button", { name: "Retry" }));
  await screen.findByText(/Reviewed 0 stored finding records/);
  expect(within(screen.getByRole("table")).getAllByText("Not assessed").length).toBeGreaterThan(0);
  expect(exportButton().disabled).toBe(false);
});

it("waits for workspace readiness and ignores an older response after changing workspaces", async () => {
  const pending = Promise.withResolvers<Response>();
  let response = () => pending.promise;
  const network = requests(() => response());
  vi.mocked(useCurrentUser).mockReturnValue({ ...session, loaded: false });
  const view = render(<CompliancePage />);
  expect(screen.getByRole("status").textContent).toContain("Loading workspace compliance");
  expect(network.fetch).not.toHaveBeenCalled();
  vi.mocked(useCurrentUser).mockReturnValue(session);
  view.rerender(<CompliancePage />);
  const first = network.fetch.mock.calls[0][1]?.signal;
  response = async () => Response.json(review([]));
  vi.mocked(useCurrentUser).mockReturnValue({ ...session, workspaceId: "other-workspace" });
  view.rerender(<CompliancePage />);
  expect(first?.aborted).toBe(true);
  await screen.findByText(/Reviewed 0 stored finding records/);
  await act(async () => pending.resolve(Response.json(review([record]))));
  expect(screen.queryByText(/Reviewed 1 stored finding records/)).toBeNull();
});
