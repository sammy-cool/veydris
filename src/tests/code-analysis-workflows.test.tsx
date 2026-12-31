// @vitest-environment jsdom

import { observeNavigation } from "./fixtures/observe-navigation";
import { BATCH_PRESET_FILES, CODE_PRESETS } from "@/lib/practiceCode";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import CodeAnalysisPage from "@/app/dashboard/code-analysis/page";
import { useCurrentUser } from "@/hooks/useCurrentUser";
import { BatchCodeQualityAnalyzer, type SourceFilePayload } from "@/lib/sonar/batchAnalyzer";
import { CodeQualityAnalyzer } from "@/lib/sonar/codeQualityAnalyzer";
import type { CodeIssue } from "@/lib/sonar/types";
import { stubWorkspaceFetch, workspaceSession as session } from "./fixtures/workspace-screen";

vi.mock("@/hooks/useCurrentUser", () => ({ useCurrentUser: vi.fn() }));
vi.mock("@/components/layout/TopHeader", () => ({ TopHeader: () => null }));

const service = { id: "service-a", name: "Checkout staging", url: "https://checkout.example.test" };
const serviceB = { id: "service-b", name: "Catalog staging", url: "https://catalog.example.test" };
const source = "export function subtotal(price: number, quantity: number) {\n  return price * quantity;\n}";
const filename = "subtotal.ts";
const digest = "e".repeat(64);
const issue: CodeIssue = {
  id: "fixture-1", ruleId: "fixture:readability", category: "CODE_SMELL", severity: "MINOR",
  title: "Document the currency contract", message: "Specify currency units at the API boundary.",
  line: 1, column: 1, snippet: "export function subtotal", effortMin: 1,
  remediation: "Describe the units in the interface documentation.",
};
const persisted = {
  id: "review-1", workspaceId: session.workspaceId, targetId: service.id, target: service,
  fileName: filename, language: "typescript", linesOfCode: 3, cyclomaticComplexity: 1,
  cognitiveComplexity: 0, technicalDebtMin: 1, qualityGate: "PASSED", securityRating: "A",
  reliabilityRating: "A", maintainabilityRating: "A", hotspotsRating: "A", bugsCount: 0,
  vulnsCount: 0, smellsCount: 1, hotspotsCount: 0, analyzedAt: "2026-01-01T00:00:00Z",
  issuesJson: JSON.stringify([{ ...issue, snippet: undefined }]), detailsAvailable: true,
};
let requests: ReturnType<typeof stubWorkspaceFetch> | undefined;

function history(targetId: string | null, analyses: unknown[] = [], workspaceId = session.workspaceId, truncated = false) {
  return Response.json({ workspaceId, targetId, analyses, truncated });
}

function result(workspaceId = session.workspaceId, targetId: string | null = service.id) {
  const base = CodeQualityAnalyzer.analyzeCode(source, filename, "typescript");
  return Response.json({
    scope: { workspaceId, targetId }, evidence: { sha256: digest },
    report: { ...base, issues: [issue], counts: { ...base.counts, codeSmells: 1, totalIssues: 1 } },
  });
}

function analysisRequests(
  override: (url: URL, init: RequestInit) => Response | Promise<Response> | undefined = () => undefined,
) {
  requests = stubWorkspaceFetch((url, init) => {
    const response = override(url, init);
    if (response) return response;
    if (!init.method && url.pathname === "/api/targets") return Response.json([service, serviceB]);
    if (!init.method && url.pathname === "/api/code-analysis") return history(url.searchParams.get("targetId"));
  });
  return requests;
}

function change(label: string | RegExp, value: string) {
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
}

function chooseTab(name: string | RegExp) {
  fireEvent.click(screen.getByRole("tab", { name }));
}

async function fillAnalysis() {
  await screen.findByRole("option", { name: service.name });
  change("File Name", filename);
  change("Language", "typescript");
  change("Source code to analyze", source);
  change("Attach Target (Optional)", service.id);
}

function captureDownloads() {
  const create = vi.fn<(_blob: Blob) => string>(() => "blob:fixture-export");
  const revoke = vi.fn();
  const downloads: string[] = [];
  vi.stubGlobal("URL", class extends URL {
    static override readonly createObjectURL = create;
    static override readonly revokeObjectURL = revoke;
  });
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
    downloads.push(this.download);
  });
  return { create, revoke, downloads };
}

beforeEach(() => {
  vi.mocked(useCurrentUser).mockReturnValue(session);
  requests = undefined;
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  requests?.assertExpectedRequests();
});

describe("submitting source and reading analysis evidence", () => {
  it("does not load workspace records until a workspace has been resolved", () => {
    const network = analysisRequests();
    vi.mocked(useCurrentUser).mockReturnValue({ ...session, loaded: false });
    const view = render(<CodeAnalysisPage />);
    expect(screen.getByRole("status").textContent).toContain("Loading workspace context");
    vi.mocked(useCurrentUser).mockReturnValue({ ...session, workspaceId: undefined });
    view.rerender(<CodeAnalysisPage />);
    expect(screen.getByRole("alert").textContent).toContain("Workspace context unavailable");
    expect(network.fetch).not.toHaveBeenCalled();
  });

  it("displays scope-bound results, filters issues, and downloads the supplied file's actual SARIF", async () => {
    const network = analysisRequests((url, init) => {
      if (url.pathname === "/api/code-analysis" && init.method === "POST") return result();
    });
    const { create, downloads, revoke } = captureDownloads();
    render(<CodeAnalysisPage />);
    await fillAnalysis();
    fireEvent.click(screen.getByRole("button", { name: "Run SAST & Quality Gate" }));
    expect(await screen.findByRole("heading", { name: /Configured local checks passed/ })).toBeTruthy();
    expect(screen.getByText(new RegExp(digest))).toBeTruthy();
    expect(network.writes()).toEqual([{
      method: "POST", url: "/api/code-analysis",
      body: { code: source, fileName: filename, language: "typescript", targetId: service.id },
    }]);
    expect(screen.getByText(issue.title)).toBeTruthy();
    change("Filter issues by category", "BUG");
    expect(screen.queryByText(issue.title)).toBeNull();
    change("Filter issues by category", "CODE_SMELL");
    expect(screen.getByText(issue.title)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "SARIF" }));
    const exported = JSON.parse(await create.mock.calls[0][0].text());
    expect(downloads).toEqual(["subtotal.sarif"]);
    expect(exported.runs[0].results).toEqual([expect.objectContaining({
      ruleId: issue.ruleId,
      locations: [expect.objectContaining({
        physicalLocation: expect.objectContaining({ artifactLocation: { uri: filename } }),
      })],
    })]);
    expect(revoke).toHaveBeenCalledWith("blob:fixture-export");

    change("Source code to analyze", source + "\n// reviewed");
    expect(screen.queryByText(new RegExp(digest))).toBeNull();
    expect(screen.queryByRole("button", { name: "SARIF" })).toBeNull();
  });

  it("rejects an otherwise valid analysis response for a different asset and supports retry", async () => {
    let matches = false;
    const network = analysisRequests((url, init) => {
      if (url.pathname === "/api/code-analysis" && init.method === "POST") {
        return result(session.workspaceId, matches ? service.id : serviceB.id);
      }
    });
    render(<CodeAnalysisPage />);
    await fillAnalysis();
    const submit = screen.getByRole("button", { name: "Run SAST & Quality Gate" });
    fireEvent.click(submit);
    expect((await screen.findByRole("alert")).textContent).toContain("Code analysis failed");
    expect(screen.queryByRole("button", { name: "SARIF" })).toBeNull();
    matches = true;
    fireEvent.click(submit);
    expect(await screen.findByRole("heading", { name: /Configured local checks passed/ })).toBeTruthy();
    expect(network.writes()).toHaveLength(2);
  });

  it("aborts analysis on workspace change and discards a late previous-workspace report", async () => {
    const pending = Promise.withResolvers<Response>();
    let activeWorkspace = session.workspaceId;
    const network = analysisRequests((url, init) => {
      if (url.pathname === "/api/code-analysis" && init.method === "POST") return pending.promise;
      if (url.pathname === "/api/code-analysis" && !init.method) {
        return history(null, [], activeWorkspace);
      }
    });
    const view = render(<CodeAnalysisPage />);
    await fillAnalysis();
    fireEvent.click(screen.getByRole("button", { name: "Run SAST & Quality Gate" }));
    const signal = network.fetch.mock.calls.find(([, options]) => options?.method === "POST")?.[1]?.signal;
    expect(signal?.aborted).toBe(false);
    activeWorkspace = "workspace-b";
    vi.mocked(useCurrentUser).mockReturnValue({ ...session, workspaceId: activeWorkspace });
    view.rerender(<CodeAnalysisPage />);
    await screen.findByRole("option", { name: service.name });
    expect(signal?.aborted).toBe(true);
    await act(async () => pending.resolve(result()));
    expect(screen.queryByText(new RegExp(digest))).toBeNull();
    expect(screen.queryByRole("alert")).toBeNull();
    expect((screen.getByLabelText("File Name") as HTMLInputElement).value).toBe("");
  });

  it("submits only the remaining batch files and hides batch reports after the project inputs change", async () => {
    const file = { path: "src/currency.ts", language: "typescript", content: source };
    const network = analysisRequests((url, init) => {
      if (url.pathname === "/api/code-analysis/batch" && init.method === "POST") {
        const report = BatchCodeQualityAnalyzer.analyzeProject([file] satisfies SourceFilePayload[], "Currency project");
        return Response.json({ report, scope: { workspaceId: session.workspaceId, targetId: service.id }, evidence: { sha256: digest } });
      }
    });
    render(<CodeAnalysisPage />);
    await screen.findByRole("option", { name: service.name });
    chooseTab(/Multi-File Project/);
    fireEvent.click(screen.getByRole("button", { name: "Load sample project" }));
    change("Project / Repository Name", "Currency project");
    change(/Attach Monitored Target/, service.id);
    fireEvent.click(screen.getAllByRole("button", { name: /^Remove file/ })[2]);
    fireEvent.click(screen.getAllByRole("button", { name: /^Remove file/ })[1]);
    change("Batch file 1 path", file.path);
    const sourceEditor = screen.getAllByRole("textbox").find((element) => element.tagName === "TEXTAREA");
    expect(sourceEditor).toBeDefined();
    fireEvent.change(sourceEditor!, { target: { value: source } });
    fireEvent.click(screen.getByRole("button", { name: "Run Batch Project SAST" }));
    expect(await screen.findByRole("button", { name: "Export Project SARIF" })).toBeTruthy();
    expect(network.writes()).toEqual([{
      url: "/api/code-analysis/batch", method: "POST",
      body: { files: [file], projectName: "Currency project", targetId: service.id },
    }]);
    change("Batch file 1 path", "src/modified.ts");
    expect(screen.queryByRole("button", { name: "Export Project SARIF" })).toBeNull();
  });
});

describe("saved history and offline Sonar evidence", () => {
  it("discards a late history response for the previously selected target", async () => {
    const pending = Promise.withResolvers<Response>();
    const newer = { ...persisted, id: "review-new", fileName: "catalog.ts", target: serviceB, targetId: serviceB.id };
    const network = analysisRequests((url) => {
      if (url.pathname !== "/api/code-analysis") return;
      const filter = url.searchParams.get("targetId");
      if (filter === service.id) return pending.promise;
      if (filter === serviceB.id) return history(serviceB.id, [newer]);
      return history(null);
    });
    render(<CodeAnalysisPage />);
    await screen.findByRole("option", { name: service.name });
    chooseTab(/Recent history/);
    change("Filter audit history by target", service.id);
    const previous = network.fetch.mock.calls.find(([url]) => url.endsWith(`targetId=${service.id}`))?.[1]?.signal;
    expect(previous?.aborted).toBe(false);
    change("Filter audit history by target", serviceB.id);
    expect(await screen.findByText(newer.fileName)).toBeTruthy();
    expect(previous?.aborted).toBe(true);
    await act(async () => pending.resolve(history(service.id, [persisted])));
    expect(screen.queryByText(filename)).toBeNull();
    expect(screen.getByText(newer.fileName)).toBeTruthy();
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("rejects a foreign record envelope and recovers with the target filter still applied", async () => {
    let matching = false;
    const network = analysisRequests((url) => {
      if (url.pathname !== "/api/code-analysis") return;
      const targetId = url.searchParams.get("targetId");
      if (targetId === null) return history(null);
      const record = matching ? persisted : { ...persisted, workspaceId: "workspace-b" };
      return history(targetId, [record], session.workspaceId, true);
    });
    render(<CodeAnalysisPage />);
    await screen.findByRole("option", { name: service.name });
    chooseTab(/Recent history/);
    change("Filter audit history by target", service.id);
    expect((await screen.findByRole("alert")).textContent).toContain("History unavailable.");
    expect(screen.queryByText(filename)).toBeNull();
    matching = true;
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText(filename)).toBeTruthy();
    expect(screen.getByText(/only the latest 20 are returned/)).toBeTruthy();
    const reads = network.fetch.mock.calls.filter(([url]) => url.includes("targetId"));
    expect(reads.map(([url, init]) => [url, init?.cache])).toEqual([
      [`/api/code-analysis?targetId=${service.id}`, "no-store"],
      [`/api/code-analysis?targetId=${service.id}`, "no-store"],
    ]);
  });

  it("lets auditors inspect and export a saved record while blocking both analysis modes and record deletion", async () => {
    vi.mocked(useCurrentUser).mockReturnValue({ ...session, role: "AUDITOR" });
    const network = analysisRequests((url) => {
      if (url.pathname === "/api/code-analysis") return history(null, [persisted]);
    });
    const { create, downloads } = captureDownloads();
    render(<CodeAnalysisPage />);
    expect((screen.getByRole("button", { name: "Run SAST & Quality Gate" }) as HTMLButtonElement).disabled).toBe(true);
    chooseTab(/Multi-File Project/);
    expect((screen.getByRole("button", { name: "Run Batch Project SAST" }) as HTMLButtonElement).disabled).toBe(true);

    chooseTab(/Recent history/);
    fireEvent.click(await screen.findByRole("button", { name: "Inspect" }));
    const dialog = within(screen.getByRole("dialog", { name: `Audit Inspection: ${filename}` }));
    expect(dialog.getByText(issue.message)).toBeTruthy();
    expect(dialog.queryByRole("button", { name: /Delete/ })).toBeNull();
    expect(screen.queryByRole("button", { name: "Clear All Audits" })).toBeNull();
    fireEvent.click(dialog.getByRole("button", { name: "Record JSON" }));
    expect(downloads).toEqual(["analysis-record.json"]);
    expect(JSON.parse(await create.mock.calls[0][0].text())).toEqual(persisted);
    expect(network.writes()).toEqual([]);
  });

  it("requires a separate bulk-delete confirmation and reloads records after deletion", async () => {
    let records = [persisted];
    const network = analysisRequests((url, init) => {
      if (url.pathname !== "/api/code-analysis") return;
      if (init.method !== "DELETE") return history(null, records);
      records = [];
      return Response.json({ success: true });
    });
    render(<CodeAnalysisPage />);
    chooseTab(/Recent history/);
    fireEvent.click(await screen.findByRole("button", { name: "Clear All Audits" }));
    fireEvent.click(within(screen.getByRole("dialog", { name: "Clear All Code Analysis Audits" })).getByRole("button", { name: "Cancel" }));
    expect(network.writes()).toEqual([]);
    expect(screen.getByText(filename)).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Clear All Audits" }));
    fireEvent.click(within(screen.getByRole("dialog", { name: "Clear All Code Analysis Audits" })).getByRole("button", { name: "Clear All Audits" }));
    expect(await screen.findByText("No code quality analysis runs recorded yet.")).toBeTruthy();
    expect(screen.queryByText(filename)).toBeNull();
    expect(network.writes()).toEqual([{ url: "/api/code-analysis?confirm=true", method: "DELETE", body: undefined }]);
  });

  it("preserves the reported Sonar status locally and clears displayed evidence when edited", async () => {
    const network = analysisRequests();
    render(<CodeAnalysisPage />);
    chooseTab("Sonar evidence");
    await waitFor(() => expect(network.fetch).toHaveBeenCalledTimes(2));
    change(/Webhook JSON/, "{invalid");
    fireEvent.click(screen.getByRole("button", { name: "Inspect report" }));
    expect((await screen.findByRole("alert")).textContent).toBe("Malformed JSON payload.");

    change(/Webhook JSON/, JSON.stringify({
      project: { key: "workspace-fixture" },
      analysedAt: "2026-01-01T00:00:00Z", status: "SUCCESS",
      qualityGate: { status: "ERROR", conditions: [{ metric: "coverage", status: "NO_VALUE" }] },
    }));
    fireEvent.click(screen.getByRole("button", { name: "Inspect report" }));
    const report = within(screen.getByRole("region", { name: "Reported evidence" }));
    expect(report.getByText("workspace-fixture")).toBeTruthy();
    expect(report.getByText("Unverified provenance")).toBeTruthy();
    expect(report.getByText("ERROR")).toBeTruthy();
    expect(report.getByRole("cell", { name: "NO_VALUE" })).toBeTruthy();
    expect(screen.queryByRole("alert")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Clear" }));
    expect(screen.queryByRole("region", { name: "Reported evidence" })).toBeNull();
    expect(network.fetch).toHaveBeenCalledTimes(2);
  });
});

describe("analysis deletion and export", () => {
  it("retains the inspection after a rejected deletion and refreshes history on confirmed retry", async () => {
    let allowed = false;
    let records = [persisted];
    const api = analysisRequests((url, init) => {
      if (url.pathname !== "/api/code-analysis") return;
      if (init.method !== "DELETE") return history(null, records);
      if (!allowed) return Response.json({ error: "Deletion refused." }, { status: 409 });
      records = [];
      return Response.json({ success: true });
    });
    const confirm = vi.spyOn(window, "confirm").mockReturnValueOnce(false).mockReturnValue(true);
    render(<CodeAnalysisPage />);
    chooseTab(/Recent history/);
    fireEvent.click(await screen.findByRole("button", { name: "Inspect" }));
    const dialog = within(screen.getByRole("dialog", { name: /Audit Inspection/ }));
    const remove = dialog.getByRole("button", { name: "Delete Audit" });
    fireEvent.click(remove);
    expect(api.writes()).toEqual([]);
    fireEvent.click(remove);
    expect(await screen.findByText("Deletion refused.")).toBeTruthy();
    expect(dialog.getByText(issue.message)).toBeTruthy();
    allowed = true;
    fireEvent.click(remove);
    expect(await screen.findByText("No code quality analysis runs recorded yet.")).toBeTruthy();
    expect(screen.queryByRole("dialog", { name: /Audit Inspection/ })).toBeNull();
    expect(confirm).toHaveBeenCalledTimes(3);
    expect(api.writes()).toEqual(Array.from({ length: 2 }, () => ({
      url: "/api/code-analysis?id=review-1", method: "DELETE",
    })));
  });

  it("ignores a completed deletion from the previous workspace without refreshing history", async () => {
    const pending = Promise.withResolvers<Response>();
    let workspaceId = session.workspaceId;
    const api = analysisRequests((url, init) => {
      if (url.pathname !== "/api/code-analysis") return;
      if (init.method === "DELETE") return pending.promise;
      return history(null, workspaceId === session.workspaceId ? [persisted] : [], workspaceId);
    });
    vi.spyOn(window, "confirm").mockReturnValue(true);
    const view = render(<CodeAnalysisPage />);
    chooseTab(/Recent history/);
    fireEvent.click(await screen.findByRole("button", { name: "Inspect" }));
    fireEvent.click(screen.getByRole("button", { name: "Delete Audit" }));
    expect(api.writes()).toHaveLength(1);
    const mutation = api.fetch.mock.calls.find(([, init]) => init?.method === "DELETE")?.[1];
    workspaceId = "workspace-b";
    vi.mocked(useCurrentUser).mockReturnValue({ ...session, workspaceId });
    view.rerender(<CodeAnalysisPage />);
    chooseTab(/Recent history/);
    await screen.findByText("No code quality analysis runs recorded yet.");
    expect(mutation?.signal?.aborted).toBe(true);
    const before = api.fetch.mock.calls.length;
    await act(async () => pending.resolve(Response.json({ success: true })));
    expect(api.fetch).toHaveBeenCalledTimes(before);
    expect(screen.queryByText(filename)).toBeNull();
  });

  it("exports the scope-bound local issues in Sonar generic format", async () => {
    analysisRequests((url, init) => {
      if (url.pathname === "/api/code-analysis" && init.method === "POST") return result();
    });
    const { create, downloads } = captureDownloads();
    render(<CodeAnalysisPage />);
    await fillAnalysis();
    fireEvent.click(screen.getByRole("button", { name: "Run SAST & Quality Gate" }));
    fireEvent.click(await screen.findByRole("button", { name: /Sonar JSON|Sonar Issues/i }));
    expect(downloads).toEqual(["subtotal-sonar-issues.json"]);
    const payload = JSON.parse(await create.mock.calls[0][0].text());
    expect(payload.issues).toEqual([expect.objectContaining({
      ruleId: issue.ruleId,
      primaryLocation: expect.objectContaining({ filePath: filename, message: `${issue.title}: ${issue.message}` }),
    })]);
  });
});

it("retains a batch draft after a server refusal and exports only a confirmed batch report", async () => {
  const projectName = "Currency review";
  const file = { path: "src/currency.js", language: "javascript", content: "export const currency = 'USD';\n" };
  let allow = false;
  const api = analysisRequests((url, init) => {
    if (url.pathname !== "/api/code-analysis/batch" || init.method !== "POST") return;
    if (!allow) return Response.json({ error: "Batch unavailable." }, { status: 503 });
    const report = BatchCodeQualityAnalyzer.analyzeProject([file], projectName);
    return Response.json({ report, scope: { workspaceId: session.workspaceId, targetId: null }, evidence: { sha256: digest } });
  });
  const { create, downloads } = captureDownloads();
  render(<CodeAnalysisPage />);
  chooseTab(/Multi-File Project/);
  fireEvent.click(screen.getByRole("button", { name: "Load sample project" }));
  change("Project / Repository Name", projectName);
  fireEvent.click(screen.getByRole("button", { name: "Add File" }));
  change("Batch file 4 path", file.path);
  change("Batch file 4 language", file.language);
  fireEvent.change(screen.getAllByRole("textbox").filter(element => element.tagName === "TEXTAREA")[3], {
    target: { value: file.content },
  });
  for (const remove of screen.getAllByRole("button", { name: /^Remove file/ }).slice(0, 3)) fireEvent.click(remove);
  fireEvent.click(screen.getByRole("button", { name: "Run Batch Project SAST" }));
  expect(await screen.findByText("Batch unavailable.")).toBeTruthy();
  expect(screen.getByDisplayValue(file.path)).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Export Project SARIF" })).toBeNull();
  allow = true;
  fireEvent.click(screen.getByRole("button", { name: "Run Batch Project SAST" }));
  fireEvent.click(await screen.findByRole("button", { name: "Export Project SARIF" }));
  const output = JSON.parse(await create.mock.calls[0][0].text());
  expect(downloads).toEqual(["veydris_batch_project.sarif"]);
  expect(output.runs).toHaveLength(1);
  fireEvent.click(screen.getByRole("button", { name: "Export Sonar JSON" }));
  expect(downloads[1]).toBe("veydris_batch_project-sonar-issues.json");
  expect(JSON.parse(await create.mock.calls[1][0].text())).toHaveProperty("issues");
  expect(api.writes().map(({ body }) => body)).toEqual(Array.from({ length: 2 }, () => ({ files: [file], projectName })));
});

describe("code analysis recovery and editor controls", () => {
  it("keeps history after a refused purge and reports an unknown outcome when the retry is interrupted", async () => {
    let attempt = 0;
    const api = analysisRequests((url, init) => {
      if (url.pathname !== "/api/code-analysis") return;
      if (init.method !== "DELETE") return history(null, [persisted]);
      return ++attempt === 1 ? new Response(null, { status: 503 }) : Promise.reject(new Error("Offline"));
    });
    render(<CodeAnalysisPage />);
    chooseTab(/Recent history/);
    const confirm = () => {
      fireEvent.click(screen.getByRole("button", { name: "Clear All Audits" }));
      fireEvent.click(within(screen.getByRole("dialog", { name: "Clear All Code Analysis Audits" })).getByRole("button", { name: "Clear All Audits" }));
    };
    await screen.findByText(filename);
    confirm();
    expect(await screen.findByText("Failed to clear audits (HTTP 503).")).toBeTruthy();
    expect(screen.getByText(filename)).toBeTruthy();
    confirm();
    expect(await screen.findByText("Purge outcome uncertain. Refresh history before retrying.")).toBeTruthy();
    expect(screen.getByText(filename)).toBeTruthy();
    expect(api.writes()).toEqual(Array.from({ length: 2 }, () => ({ url: "/api/code-analysis?confirm=true", method: "DELETE" })));
  });

  it("reports target inventory failure without disabling unscoped source review", async () => {
    let interrupted = true;
    const api = analysisRequests((url, init) => {
      if (url.pathname === "/api/targets") return Response.json({ error: "Target choices unavailable." }, { status: 503 });
      if (url.pathname === "/api/code-analysis" && init.method === "POST") {
        return interrupted ? Promise.reject(new Error("Offline")) : result(session.workspaceId, null);
      }
    });
    render(<CodeAnalysisPage />);
    expect(await screen.findByText("Target choices unavailable.")).toBeTruthy();
    change("File Name", filename);
    change("Language", "typescript");
    change("Source code to analyze", source);
    const run = screen.getByRole("button", { name: "Run SAST & Quality Gate" });
    fireEvent.click(run);
    expect(await screen.findByText(/Code analysis interrupted/)).toBeTruthy();
    expect(screen.getByLabelText<HTMLTextAreaElement>("Source code to analyze").value).toBe(source);
    interrupted = false;
    fireEvent.click(run);
    await screen.findByText(issue.title);
    expect(api.writes().map(({ body }) => body)).toEqual(Array.from({ length: 2 }, () => ({ code: source, fileName: filename, language: "typescript" })));
    change("Filter issues by severity", "CRITICAL");
    expect(screen.queryByText(issue.title)).toBeNull();
    change("Filter issues by severity", "MINOR");
    expect(screen.getByText(issue.title)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Clear Editor" }));
    expect(screen.getByLabelText<HTMLTextAreaElement>("Source code to analyze").value).toBe("");
    expect(screen.queryByRole("button", { name: "SARIF" })).toBeNull();
    expect((run as HTMLButtonElement).disabled).toBe(true);
  });

  it("renders the wrapped target inventory and keeps a malformed historical issue list inspectable", async () => {
    const warning = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    analysisRequests((url) => {
      if (url.pathname === "/api/targets") return Response.json({ targets: [service] });
      if (url.pathname === "/api/code-analysis") return history(null, [{ ...persisted, issuesJson: "invalid-json" }]);
    });
    render(<CodeAnalysisPage />);
    expect(await screen.findByRole("option", { name: service.name })).toBeTruthy();
    chooseTab(/Recent history/);
    fireEvent.click(await screen.findByRole("button", { name: "Inspect" }));
    const modal = within(screen.getByRole("dialog", { name: /Audit Inspection/ }));
    expect(modal.queryByText(issue.title)).toBeNull();
    expect(warning).toHaveBeenCalledWith("Failed to parse persisted audit issues JSON", expect.any(Error));
    expect(modal.getByRole("button", { name: "Record JSON" })).toBeTruthy();
  });
});

it("does not decode a target inventory response after its workspace has closed", async () => {
  const pending = Promise.withResolvers<Response>();
  let workspaceId = session.workspaceId;
  const api = analysisRequests((url) => {
    if (url.pathname === "/api/targets") return workspaceId === session.workspaceId ? pending.promise : Response.json([serviceB]);
    if (url.pathname === "/api/code-analysis") return history(null, [], workspaceId);
  });
  const view = render(<CodeAnalysisPage />);
  const request = api.fetch.mock.calls.find(([url]) => url === "/api/targets");
  workspaceId = "workspace-b";
  vi.mocked(useCurrentUser).mockReturnValue({ ...session, workspaceId });
  view.rerender(<CodeAnalysisPage />);
  await screen.findByRole("option", { name: serviceB.name });
  expect(request?.[1]?.signal?.aborted).toBe(true);
  const stale = Response.json([service]);
  const decode = vi.spyOn(stale, "json");
  await act(async () => pending.resolve(stale));
  expect(decode).not.toHaveBeenCalled();
  expect(screen.queryByRole("option", { name: service.name })).toBeNull();
});

it("opens the selected issue from its line marker and clears the report when a different preset is selected", async () => {
  analysisRequests((url, init) => {
    if (url.pathname === "/api/code-analysis" && init.method === "POST") return result();
  });
  render(<CodeAnalysisPage />);
  await fillAnalysis();
  fireEvent.click(screen.getByRole("button", { name: "Run SAST & Quality Gate" }));
  fireEvent.click(await screen.findByRole("button", { name: /L1: fixture:readability/ }));
  expect(screen.getByText(issue.remediation!)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Sample 4" }));
  expect(screen.queryByRole("button", { name: "SARIF" })).toBeNull();
  expect(screen.queryByText(issue.remediation!)).toBeNull();
  expect(screen.getByLabelText<HTMLInputElement>("File Name").value).not.toBe(filename);
});

it("keeps batch inputs available when a disconnected response leaves the write outcome unknown", async () => {
  const api = analysisRequests((url, init) => {
    if (url.pathname === "/api/code-analysis/batch" && init.method === "POST") {
      return Promise.reject(new TypeError("Disconnected"));
    }
  });
  render(<CodeAnalysisPage />);
  chooseTab(/Multi-File Project/);
  fireEvent.click(screen.getByRole("button", { name: "Load sample project" }));
  change("Project / Repository Name", "Offline review fixture");
  fireEvent.click(screen.getByRole("button", { name: "Run Batch Project SAST" }));
  expect(await screen.findByText("Batch analysis interrupted. A record may have been saved; refresh history before retrying.")).toBeTruthy();
  expect(screen.getByDisplayValue("Offline review fixture")).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Export Project SARIF" })).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Dismiss" }));
  expect(screen.queryByText(/Batch analysis interrupted/)).toBeNull();
  expect(api.writes()).toHaveLength(1);
});

it("keeps the selected history row and its details when a per-record delete loses its response", async () => {
  const api = analysisRequests((url, init) => {
    if (url.pathname !== "/api/code-analysis") return;
    if (init.method === "DELETE") return Promise.reject(new TypeError("Disconnected"));
    return history(null, [persisted]);
  });
  vi.spyOn(window, "confirm").mockReturnValue(true);
  render(<CodeAnalysisPage />);
  chooseTab(/Recent history/);
  fireEvent.click(await screen.findByRole("button", { name: "Inspect" }));
  const dialog = within(screen.getByRole("dialog", { name: /Audit Inspection/ }));
  fireEvent.click(dialog.getByRole("button", { name: "Delete Audit" }));
  expect(await screen.findByText("Deletion outcome uncertain. Refresh history before retrying.")).toBeTruthy();
  expect(dialog.getByText(issue.message)).toBeTruthy();
  fireEvent.keyDown(dialog.getByText(issue.message), { key: "Escape" });
  expect(screen.queryByRole("dialog", { name: /Audit Inspection/ })).toBeNull();
  expect(screen.getByRole("button", { name: "Inspect" })).toBeTruthy();
  expect(api.writes()).toHaveLength(1);
});

it("resets a batch draft back to the documented fixture without submitting analysis", async () => {
  const api = analysisRequests();
  render(<CodeAnalysisPage />);
  await screen.findByRole("option", { name: service.name });
  chooseTab(/Multi-File Project/);
  fireEvent.click(screen.getByRole("button", { name: "Load sample project" }));
  const path = screen.getByLabelText<HTMLInputElement>("Batch file 1 path");
  const initial = path.value;
  change("Batch file 1 path", "custom/saved-path.ts");
  fireEvent.click(screen.getByRole("button", { name: "Load sample project" }));
  expect(screen.getByLabelText<HTMLInputElement>("Batch file 1 path").value).toBe(initial);
  expect(screen.queryByDisplayValue("custom/saved-path.ts")).toBeNull();
  expect(api.writes()).toEqual([]);
});

it("keeps the editor usable when the monitored-target read disconnects", async () => {
  const api = analysisRequests(url => {
    if (url.pathname === "/api/targets") return Promise.reject(new Error("Disconnected"));
  });
  render(<CodeAnalysisPage />);
  expect(await screen.findByText("Failed to load monitored targets.")).toBeTruthy();
  change("Source code to analyze", source);
  expect(screen.getByLabelText<HTMLTextAreaElement>("Source code to analyze").value).toBe(source);
  expect(screen.queryByRole("option", { name: service.name })).toBeNull();
  expect(api.writes()).toEqual([]);
});

it("keeps the valid target options when inventory includes incomplete records", async () => {
  const api = analysisRequests(url => {
    if (url.pathname === "/api/targets") {
      return Response.json({ targets: [service, { id: "unlabelled" }, { name: "Unscoped fixture" }] });
    }
  });
  render(<CodeAnalysisPage />);
  expect(await screen.findByRole("option", { name: service.name })).toBeTruthy();
  expect(screen.queryByRole("option", { name: "Unscoped fixture" })).toBeNull();
  const selector = screen.getByLabelText<HTMLSelectElement>("Attach Target (Optional)");
  expect(Array.from(selector.options).map(option => option.value)).toEqual(["", service.id]);
  expect(api.writes()).toEqual([]);
});

it("keeps the editor usable when the target response has an unrelated shape", async () => {
  const api = analysisRequests(url => url.pathname === "/api/targets" ? Response.json({ data: [] }) : undefined);
  render(<CodeAnalysisPage />);
  await act(async () => {});
  change("Source code to analyze", source);
  expect(screen.getByLabelText<HTMLTextAreaElement>("Source code to analyze").value).toBe(source);
  expect(screen.queryByRole("option", { name: service.name })).toBeNull();
  expect(api.writes()).toEqual([]);
});

it("dismisses the history deletion confirmation by keyboard without issuing a mutation", async () => {
  const api = analysisRequests((url, init) => {
    if (url.pathname === "/api/code-analysis" && !init.method) return history(null, [persisted]);
  });
  render(<CodeAnalysisPage />);
  chooseTab(/Recent history/);
  fireEvent.click(await screen.findByRole("button", { name: "Clear All Audits" }));
  const dialog = screen.getByRole("dialog", { name: "Clear All Code Analysis Audits" });
  fireEvent.keyDown(dialog, { key: "Escape" });
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(screen.getByRole("button", { name: "Inspect" })).toBeTruthy();
  expect(api.writes()).toEqual([]);
});

it("starts with empty source and project inputs and requires an explicit sample choice", async () => {
  const api = analysisRequests();
  render(<CodeAnalysisPage />);
  await screen.findByRole("option", { name: service.name });
  const editor = screen.getByLabelText<HTMLTextAreaElement>("Source code to analyze");
  expect(editor.value).toBe("");
  expect(screen.getByRole<HTMLButtonElement>("button", { name: "Run SAST & Quality Gate" }).disabled).toBe(true);
  fireEvent.click(screen.getByRole("button", { name: "Sample 1" }));
  expect(editor.value).not.toBe("");
  chooseTab(/Multi-File Project/);
  expect(screen.queryByLabelText("Batch file 1 path")).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Add File" }));
  expect(screen.getByRole<HTMLButtonElement>("button", { name: "Run Batch Project SAST" }).disabled).toBe(true);
  expect(api.writes()).toEqual([]);
});

it("keeps preview reports readable while disabling single and batch evidence downloads", async () => {
  analysisRequests((url, init) => {
    if (init.method !== "POST") return;
    const scope = { workspaceId: session.workspaceId, targetId: null };
    if (url.pathname === "/api/code-analysis/batch") {
      return Response.json({ scope, previewOnly: true, report: BatchCodeQualityAnalyzer.analyzeProject(BATCH_PRESET_FILES, "Practice") });
    }
    if (url.pathname === "/api/code-analysis") {
      const preset = CODE_PRESETS[1];
      return Response.json({ scope, previewOnly: true, report: CodeQualityAnalyzer.analyzeCode(preset.code, preset.fileName, preset.language) });
    }
  });
  render(<CodeAnalysisPage />);
  await screen.findByRole("option", { name: service.name });
  fireEvent.click(screen.getByRole("button", { name: "Sample 2" }));
  fireEvent.click(screen.getByRole("button", { name: "Run SAST & Quality Gate" }));
  expect(await screen.findByText(/This result was not saved/)).toBeTruthy();
  expect(screen.getByRole<HTMLButtonElement>("button", { name: "SARIF" }).disabled).toBe(true);
  chooseTab(/Multi-File Project/);
  fireEvent.click(screen.getByRole("button", { name: "Load sample project" }));
  change("Project / Repository Name", "Practice");
  fireEvent.click(screen.getByRole("button", { name: "Run Batch Project SAST" }));
  expect((await screen.findByRole<HTMLButtonElement>("button", { name: "Export Project SARIF" })).disabled).toBe(true);
});

it("redirects an expired target inventory without writing an analysis", async () => {
  const assign = observeNavigation();
  const api = analysisRequests(url => url.pathname === "/api/targets" ? new Response(null, { status: 401 }) : undefined);
  render(<CodeAnalysisPage />);
  await waitFor(() => expect(assign).toHaveBeenCalledWith("/login"));
  expect(api.writes()).toEqual([]);
});

it("keeps gutter position, severity filters and disclosure state aligned with the supplied report", async () => {
  const issues = ["BLOCKER", "CRITICAL", "MAJOR", "INFO"].map((severity, i) => ({
    ...issue, severity, id: String(i), title: "Currency review " + i, line: i % 3 + 1,
  }));
  analysisRequests((url, init) => {
    if (url.pathname !== "/api/code-analysis" || init.method !== "POST") return;
    const base = CodeQualityAnalyzer.analyzeCode(source, filename, "typescript");
    return Response.json({ scope: { workspaceId: session.workspaceId, targetId: service.id },
      report: { ...base, issues, ratings: { security: "B", reliability: "C", maintainability: "D", hotspots: "E" },
        counts: { ...base.counts, codeSmells: issues.length, totalIssues: issues.length } } });
  });
  render(<CodeAnalysisPage />);
  await fillAnalysis();
  const editor = screen.getByLabelText("Source code to analyze");
  fireEvent.scroll(editor, { target: { scrollTop: 72 } });
  expect(editor.previousElementSibling?.scrollTop).toBe(72);
  fireEvent.click(screen.getByRole("button", { name: "Run SAST & Quality Gate" }));
  await screen.findByText(issues[0].title);
  for (const grade of ["B", "C", "D", "E"]) expect(screen.getByText(grade)).toBeTruthy();
  for (const item of issues) {
    const toggle = screen.getByText(item.title).closest("button")!;
    expect(toggle.textContent).toContain(item.severity);
    fireEvent.click(toggle);
    expect(toggle.getAttribute("aria-expanded")).toBe("true");
    fireEvent.click(toggle);
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
  }
  change("Filter issues by severity", "MAJOR");
  expect(screen.getByText(issues[2].title)).toBeTruthy();
  expect(screen.queryByText(issues[0].title)).toBeNull();
});
