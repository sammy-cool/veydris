// @vitest-environment jsdom

import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { VulnerabilityDrawer } from "@/components/ui/Drawer";
import type { VulnerabilityDto } from "@/types";
import { captureWorkspaceDownload } from "./fixtures/workspace-screen";

const finding = {
  id: "catalog-review-1", targetId: "catalog", title: "Missing permissions policy",
  severity: "LOW", cvssScore: 3.1, status: "IN_REVIEW", affectedUrl: "https://catalog.example.test/",
  httpMethod: "GET", parameter: "response headers", description: "The stored response omitted the policy header.",
  proofOfConcept: "HTTP/1.1 200 OK\nContent-Type: text/plain",
  remediation: "Set the response policy header.", detectedAt: "2026-01-02T03:04:05Z",
} satisfies VulnerabilityDto;

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

it("exports the selected advisory with its recorded review status and verification limits", async () => {
  const download = captureWorkspaceDownload();
  render(<VulnerabilityDrawer vulnerability={finding} isOpen onClose={vi.fn()} />);
  fireEvent.click(screen.getByRole("button", { name: "Export .md" }));
  expect(download.filenames).toEqual(["veydris-advisory-catalog-.md"]);
  const document = await download.create.mock.calls[0][0].text();
  expect(document).toContain(`# Security Advisory: ${finding.title}`);
  expect(document).toContain("Recorded triage status**: IN_REVIEW");
  expect(document).toContain("Remediation verification**: Not verified");
  expect(document).toContain(finding.affectedUrl);
  expect(document).toContain(finding.proofOfConcept);
  expect(download.revoke).toHaveBeenCalledExactlyOnceWith("blob:fixture-export");
});

it("confirms a completed evidence copy, then clears the feedback", async () => {
  vi.useFakeTimers();
  const clipboard = vi.fn<(value: string) => Promise<void>>()
    .mockRejectedValueOnce(new Error("Clipboard blocked")).mockResolvedValueOnce(undefined);
  vi.stubGlobal("navigator", { clipboard: { writeText: clipboard } });
  render(<VulnerabilityDrawer vulnerability={finding} isOpen onClose={vi.fn()} />);
  const copy = screen.getByRole("button", { name: "Copy PoC" });
  await act(async () => fireEvent.click(copy));
  expect(screen.queryByRole("button", { name: /^Copied/ })).toBeNull();
  await act(async () => fireEvent.click(copy));
  expect(screen.getByRole("button", { name: /^Copied/ })).toBeTruthy();
  expect(clipboard.mock.calls).toEqual([[finding.proofOfConcept], [finding.proofOfConcept]]);
  await act(() => vi.advanceTimersByTimeAsync(2000));
  expect(screen.getByRole("button", { name: "Copy PoC" })).toBeTruthy();
});

it("does not show a previous finding's clipboard success for the next record", async () => {
  const pending = Promise.withResolvers<void>();
  vi.stubGlobal("navigator", { clipboard: { writeText: vi.fn(() => pending.promise) } });
  const onClose = vi.fn();
  const view = render(<VulnerabilityDrawer vulnerability={finding} isOpen onClose={onClose} />);
  fireEvent.click(screen.getByRole("button", { name: "Copy PoC" }));
  const next = { ...finding, id: "billing-review-1", title: "Billing response policy", proofOfConcept: "Stored billing response" };
  view.rerender(<VulnerabilityDrawer vulnerability={next} isOpen onClose={onClose} />);
  await act(() => pending.resolve());
  const details = within(screen.getByRole("dialog", { name: next.title }));
  expect(details.getByText(next.proofOfConcept)).toBeTruthy();
  expect(details.getByRole("button", { name: "Copy PoC" })).toBeTruthy();
});

it("copies the selected framework patch and reports success only for that framework", async () => {
  const writeText = vi.fn<(value: string) => Promise<void>>().mockResolvedValue(undefined);
  vi.stubGlobal("navigator", { clipboard: { writeText } });
  render(<VulnerabilityDrawer vulnerability={finding} isOpen onClose={vi.fn()} />);
  const tabs = within(screen.getByRole("tablist", { name: "Patch framework" }));
  fireEvent.click(tabs.getByRole("tab", { name: "NGINX (conf)" }));
  const patch = screen.getByRole("tab", { selected: true });
  expect(patch.textContent).toBe("NGINX (conf)");
  const displayed = document.querySelectorAll("pre")[1].textContent;
  await act(async () => fireEvent.click(screen.getByRole("button", { name: "Copy Drop-In Patch" })));
  expect(writeText).toHaveBeenCalledExactlyOnceWith(displayed);
  expect(screen.getByRole("button", { name: "Copied Patch!" })).toBeTruthy();
  fireEvent.click(tabs.getByRole("tab", { name: "Apache (.htaccess)" }));
  expect(screen.getByRole("button", { name: "Copy Drop-In Patch" })).toBeTruthy();
});

it("passes the selected record to triage actions and closes before opening remediation", () => {
  const onClose = vi.fn();
  const onStatusChange = vi.fn();
  const studio = vi.fn(() => expect(onClose).toHaveBeenCalledOnce());
  render(<VulnerabilityDrawer vulnerability={finding} isOpen onClose={onClose}
    onStatusChange={onStatusChange} onOpenRemediationStudio={studio} />);
  for (const name of ["Reopen Issue", "Record Resolution", "False Positive"]) {
    fireEvent.click(screen.getByRole("button", { name }));
  }
  expect(onStatusChange.mock.calls).toEqual(["OPEN", "RESOLVED", "FALSE_POSITIVE"].map(status => [finding.id, status]));
  fireEvent.click(screen.getByRole("button", { name: "Remediation Studio" }));
  expect(studio).toHaveBeenCalledExactlyOnceWith(finding);
});
