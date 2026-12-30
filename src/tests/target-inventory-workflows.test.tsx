// @vitest-environment jsdom

import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import TargetsPage from "@/app/dashboard/targets/page";
import { useCurrentUser } from "@/hooks/useCurrentUser";
import { targetPageQuery } from "@/lib/dashboard/targetPage";
import type { TargetDto } from "@/types";
import { captureWorkspaceDownload, stubWorkspaceFetch, workspaceSession } from "./fixtures/workspace-screen";

vi.mock("@/hooks/useCurrentUser", () => ({ useCurrentUser: vi.fn() }));
vi.mock("@/components/layout/TopHeader", () => ({ TopHeader: () => null }));

const operator = { ...workspaceSession, role: "OPERATOR" as const };
const catalog = {
  id: "catalog", name: "Catalog / Staging", url: "https://catalog.example.test/", workspaceId: operator.workspaceId,
  environment: "staging", securityScore: 0, sslStatus: "Unassessed", lastScannedAt: null,
  createdAt: "2026-12-01T00:00:00Z", _count: { vulnerabilities: 0, scanJobs: 0, codeAnalyses: 0 },
} satisfies TargetDto;

function inventory(items: TargetDto[], page = 1, total = items.length) {
  return Response.json({ items, page, total, totalPages: Math.ceil(total / 50), limit: 50 });
}

beforeEach(() => vi.mocked(useCurrentUser).mockReturnValue(operator));

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

it("returns from an empty later page without presenting it as an empty workspace", async () => {
  const api = stubWorkspaceFetch((url) => {
    if (url.pathname !== "/api/targets") return;
    const page = Number(url.searchParams.get("page"));
    return page === 1 ? inventory([catalog], 1, 51) : inventory([], 2, 51);
  });
  render(<TargetsPage />);
  await screen.findByRole("heading", { name: catalog.name });
  fireEvent.click(screen.getByRole("button", { name: "Next" }));
  expect(await screen.findByText("Page 2 of 2 · 0 returned records")).toBeTruthy();
  expect(screen.getByText(/No targets returned for this page/)).toBeTruthy();
  expect(screen.getByText("51")).toBeTruthy();
  expect(screen.getByRole<HTMLButtonElement>("button", { name: "Next" }).disabled).toBe(true);
  fireEvent.click(screen.getByRole("button", { name: "First page" }));
  expect(await screen.findByRole("heading", { name: catalog.name })).toBeTruthy();
  expect(api.fetch.mock.calls.map(([path]) => path)).toEqual([1, 2, 1].map(targetPageQuery));
  expect(api.writes()).toEqual([]);
  api.assertExpectedRequests();
});

it("clears a registration draft when the operator cancels the dialog", async () => {
  const api = stubWorkspaceFetch(url => url.pathname === "/api/targets" ? inventory([catalog]) : undefined);
  render(<TargetsPage />);
  await screen.findByRole("heading", { name: catalog.name });
  const add = screen.getByRole("button", { name: "Add Target Domain" });
  fireEvent.click(add);
  const dialog = within(screen.getByRole("dialog", { name: "Add Monitored Target" }));
  const name = dialog.getByLabelText("Target name");
  fireEvent.change(name, { target: { value: "Discarded asset" } });
  fireEvent.keyDown(name, { key: "Escape" });
  expect(screen.queryByRole("dialog")).toBeNull();
  fireEvent.click(add);
  expect(screen.getByLabelText<HTMLInputElement>("Target name").value).toBe("");
  expect(api.writes()).toEqual([]);
  api.assertExpectedRequests();
});

it("downloads only the returned target export and releases the temporary URL", async () => {
  const result = Promise.withResolvers<Response>();
  const api = stubWorkspaceFetch((url) => {
    if (url.pathname === "/api/targets") return inventory([catalog]);
    if (url.pathname === "/api/remediation/waf") return result.promise;
  });
  const download = captureWorkspaceDownload();
  render(<TargetsPage />);
  await screen.findByRole("heading", { name: catalog.name });
  vi.useFakeTimers();
  fireEvent.click(screen.getByRole("button", { name: "WAF example" }));
  expect(download.create).not.toHaveBeenCalled();
  expect(screen.getByRole<HTMLButtonElement>("button", { name: "Refresh" }).disabled).toBe(true);
  await act(() => result.resolve(new Response("# Reviewed export fixture\n", { headers: { "Content-Type": "text/plain; charset=utf-8" } })));

  expect(download.filenames).toEqual(["veydris-catalog-staging-waf.conf"]);
  const blob = download.create.mock.calls[0][0];
  expect(blob.type).toBe("text/plain;charset=utf-8");
  expect(await blob.text()).toBe("# Reviewed export fixture\n");
  expect(document.querySelector("a[download]")).toBeNull();
  expect(download.revoke).not.toHaveBeenCalled();
  await act(() => vi.advanceTimersByTimeAsync(1000));
  expect(download.revoke).toHaveBeenCalledExactlyOnceWith("blob:fixture-export");
  expect(api.writes()).toEqual([{ url: "/api/remediation/waf", method: "POST", body: { targetId: catalog.id, format: "nginx", download: true } }]);
  expect(api.fetch).toHaveBeenCalledTimes(2);
  api.assertExpectedRequests();
});

it("leaves an unexpected HTML response out of the target download", async () => {
  const api = stubWorkspaceFetch((url) => {
    if (url.pathname === "/api/targets") return inventory([catalog]);
    if (url.pathname === "/api/remediation/waf") {
      return new Response("<html>Sign in again</html>", { headers: { "Content-Type": "text/html; charset=utf-8" } });
    }
  });
  const download = captureWorkspaceDownload();
  render(<TargetsPage />);
  await screen.findByRole("heading", { name: catalog.name });
  fireEvent.click(screen.getByRole("button", { name: "WAF example" }));
  await act(async () => {});
  expect(download.create).not.toHaveBeenCalled();
  expect(screen.getByRole("alert").textContent).toContain("The server did not return a configuration file.");
  expect(screen.getByRole<HTMLButtonElement>("button", { name: "WAF example" }).disabled).toBe(false);
  api.assertExpectedRequests();
});
