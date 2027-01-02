// @vitest-environment jsdom

import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { PageChecks } from "@/app/dashboard/page-checks/PageChecks";
import { useCurrentUser } from "@/hooks/useCurrentUser";
import type { PageEvidence } from "@/lib/website-check/pageEvidence";
import { captureWorkspaceDownload, workspaceSession } from "./fixtures/workspace-screen";

const { push } = vi.hoisted(() => ({ push: vi.fn() }));
vi.mock("next/navigation", () => ({ useRouter: () => ({ push }) }));
vi.mock("@/hooks/useCurrentUser", () => ({ useCurrentUser: vi.fn() }));

const operator = { ...workspaceSession, verified: true, role: "OPERATOR" as const };
const evidence: PageEvidence = {
  format: "veydris-page-1", path: "/checkout", observedAt: "2026-01-01T00:00:00.000Z", revision: "a".repeat(40),
  status: 200, kind: "html", bytes: 125,
  checks: { title: false, language: true, viewport: null, headingCount: 1, canonical: false, robotsNoindex: false,
    cacheControl: false, contentSecurityPolicy: false, contentSecurityPolicyReportOnly: false, frameOptions: false },
};
const first = { id: "first", origin: "https://catalog.example.test", path: evidence.path, environment: "staging",
  createdAt: evidence.observedAt, evidence };
const next = { ...first, id: "next", evidence: { ...evidence, observedAt: "2026-01-02T00:00:00.000Z",
  checks: { ...evidence.checks, title: true } } };
const empty = { recent: [], selected: null, earlier: null };

beforeEach(() => {
  vi.mocked(useCurrentUser).mockReturnValue(operator);
  push.mockClear();
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

function chooseFile(contents: string, size = 1024) {
  const file = { size, text: vi.fn(async () => contents) };
  fireEvent.change(screen.getByLabelText("Page evidence JSON"), { target: { files: [file] } });
  return file;
}

it("requires live workspace confirmation and removes write controls for an auditor", async () => {
  const fetch = vi.fn().mockResolvedValue(Response.json({ recent: [first], selected: first, earlier: null }));
  vi.stubGlobal("fetch", fetch);
  vi.mocked(useCurrentUser).mockReturnValue({ ...operator, loaded: false, verified: false });
  const view = render(<PageChecks run="first" />);
  expect(screen.getByRole("status").textContent).toBe("Loading workspace…");
  vi.mocked(useCurrentUser).mockReturnValue({ ...operator, verified: false });
  view.rerender(<PageChecks run="first" />);
  expect(screen.getByRole("alert").textContent).toContain("Could not confirm workspace access");
  expect(fetch).not.toHaveBeenCalled();
  vi.mocked(useCurrentUser).mockReturnValue({ ...operator, role: "AUDITOR" });
  view.rerender(<PageChecks run="first" />);
  await screen.findByRole("heading", { name: "Add a page title" });
  expect(screen.getByRole("link", { name: "W3C page title guidance" }).getAttribute("href")).toMatch(/^https:\/\/www\.w3\.org/);
  expect(screen.queryByRole("button", { name: "Save page check" })).toBeNull();
  expect(screen.queryByRole("link", { name: "Import a recheck" })).toBeNull();
});

it("ignores a late report after navigation and lets a developer recover from a failed lookup", async () => {
  const pending = Promise.withResolvers<Response>();
  const newer = { recent: [next, first], selected: next, earlier: first };
  const fetch = vi.fn().mockReturnValueOnce(pending.promise)
    .mockResolvedValueOnce(Response.json({ error: "Page check not found." }, { status: 404 }))
    .mockResolvedValueOnce(Response.json(newer));
  vi.stubGlobal("fetch", fetch);
  const download = captureWorkspaceDownload();
  const view = render(<PageChecks run="first" />);
  view.rerender(<PageChecks run="next" />);
  const signal = fetch.mock.calls[0][1].signal as AbortSignal;
  expect(signal.aborted).toBe(true);
  expect((await screen.findByRole("alert")).textContent).toContain("Page check not found.");
  expect(screen.getByRole("link", { name: "Open saved page checks" }).getAttribute("href")).toBe("/dashboard/page-checks");
  await act(async () => pending.resolve(Response.json({ recent: [first], selected: first, earlier: null })));
  expect(screen.queryByRole("heading", { name: "Add a page title" })).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Retry" }));
  expect((await screen.findByRole("region", { name: "Recheck comparison" })).textContent).toContain("Resolved");
  expect(screen.queryByRole("alert")).toBeNull();
  expect(screen.getByRole("link", { name: "Open earlier run" }).getAttribute("href")).toContain("?run=first");
  expect(screen.getByLabelText<HTMLInputElement>("Website URL").value).toBe(first.origin + first.path);
  expect(screen.getByText(/node scripts\/check-page.mjs 3000 \/checkout/)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Download redacted JSON" }));
  expect(download.filenames).toEqual(["veydris-page-evidence.json"]);
  expect(JSON.parse(await download.create.mock.calls[0][0].text())).toEqual(next.evidence);
});

it("rejects invalid files locally and reuses an import key when the same request is retried", async () => {
  const save = Promise.withResolvers<Response>();
  const fetch = vi.fn().mockResolvedValueOnce(Response.json(empty)).mockReturnValueOnce(save.promise)
    .mockResolvedValueOnce(Response.json({ id: "new-report" }, { status: 200 }));
  vi.stubGlobal("fetch", fetch);
  render(<PageChecks />);
  const form = (await screen.findByRole("button", { name: "Save page check" })).closest("form")!;
  fireEvent.change(screen.getByLabelText("Website URL"), { target: { value: first.origin + first.path } });
  const large = chooseFile("", 16_385);
  fireEvent.submit(form);
  expect((await screen.findByRole("alert")).textContent).toContain("16 KiB");
  expect(large.text).not.toHaveBeenCalled();
  chooseFile("{");
  fireEvent.submit(form);
  await waitFor(() => expect(screen.getByRole("alert").textContent).toContain("the local page checker"));
  expect(fetch).toHaveBeenCalledTimes(1);
  chooseFile(JSON.stringify(evidence));
  fireEvent.submit(form);
  await screen.findByRole("button", { name: "Saving…" });
  await waitFor(() => expect(fetch).toHaveBeenCalledTimes(2));
  await act(async () => save.resolve(new Response("", { status: 502 })));
  expect((await screen.findByRole("alert")).textContent).toContain("Could not save the report");
  fireEvent.submit(form);
  await waitFor(() => expect(push).toHaveBeenCalledExactlyOnceWith("/dashboard/page-checks?run=new-report"));
  expect(fetch.mock.calls[1][1].headers["Idempotency-Key"]).toBe(fetch.mock.calls[2][1].headers["Idempotency-Key"]);
  expect(JSON.parse(fetch.mock.calls[2][1].body)).toEqual({ url: first.origin + first.path, evidence });
});
