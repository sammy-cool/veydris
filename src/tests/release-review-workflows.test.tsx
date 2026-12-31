// @vitest-environment jsdom
import { File as FixtureFile, Blob as FixtureBlob } from "node:buffer";
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { ReleaseReview } from "@/app/review/ReleaseReview";
import { localReport } from "./release-review-fixtures";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

function upload(label: string, report: unknown) {
  const file = new FixtureFile([JSON.stringify(report)], "launch-example.json");
  fireEvent.change(screen.getByLabelText(label), { target: { files: [file] } });
}

function enter(label: string, value: string) {
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
}

function recordPassingJourney() {
  enter("Task and expected result", "Open fixture catalog");
  enter("What actually happened", "Fixture item appeared");
  enter("Your browser check", "passed");
}

const result = () => within(screen.getByRole("region", { name: "Review result" }).querySelector<HTMLElement>('[aria-live="polite"]')!);

it("asks for a whole-millisecond budget before judging otherwise complete evidence", async () => {
  render(<ReleaseReview />);
  upload("Local report", localReport(20));
  await screen.findByText(/Imported local run/);
  recordPassingJourney();
  enter("Maximum P95 (ms)", "19.5");
  expect(result().getByRole("heading").textContent).toBe("Evidence missing");
  expect(result().getByText(/Set your maximum acceptable P95/)).toBeTruthy();
  expect(result().queryAllByText(/exceeded your limit/)).toHaveLength(0);

  enter("Maximum P95 (ms)", "19");
  expect(result().getByRole("heading").textContent).toBe("Fix before proceeding");
  expect(result().getAllByText(/exceeded your limit by 1 ms/)).toHaveLength(2);
  enter("Maximum P95 (ms)", "20");
  expect(result().getByRole("heading").textContent).toBe("Local criteria met");
});

it("withdraws a comparison after a bad replacement and requires confirmation for the recovered baseline", async () => {
  render(<ReleaseReview />);
  fireEvent.click(screen.getByRole("button", { name: "Verify a change" }));
  upload("Local report", localReport(20));
  upload("Earlier report", localReport(10, 1));
  fireEvent.click(await screen.findByRole("checkbox"));
  expect(result().getByText(/Repeat both builds/)).toBeTruthy();

  upload("Earlier report", { format: "unknown" });
  expect((await screen.findByRole("alert")).textContent).toContain("Invalid baseline");
  expect(screen.queryByRole("checkbox")).toBeNull();
  expect(result().getByText(/Import a completed run from the earlier build/)).toBeTruthy();
  expect(result().queryByText(/Repeat both builds/)).toBeNull();

  upload("Earlier report", localReport(25, 1));
  const confirmation = await screen.findByRole<HTMLInputElement>("checkbox");
  expect(confirmation.checked).toBe(false);
  expect(screen.queryByRole("alert")).toBeNull();
  expect(result().getByText(/Confirm the same app/)).toBeTruthy();
  fireEvent.click(confirmation);
  expect(screen.getAllByText(/25 → 20 ms \(-5 ms\)/)).toHaveLength(2);
});

it("downloads workspace evidence and remaining checks while the shareable summary omits private fields", async () => {
  const context = {
    target: { id: "fixture-app", name: "Fixture workspace app", environment: "staging" },
    commitUrl: "https://github.com/example/catalog/commit/" + "a".repeat(40),
  };
  render(<ReleaseReview context={context} />);
  fireEvent.click(screen.getByText("More workspace tools"));
  expect(screen.getByRole("link", { name: /Review saved workspace findings/ }).getAttribute("href"))
    .toBe("/dashboard/reports");
  upload("Local report", localReport(20));
  await screen.findByText(/Imported local run/);
  recordPassingJourney();

  fireEvent.click(screen.getByText("Share in a pull request"));
  const markdown = screen.getByRole<HTMLTextAreaElement>("textbox", { name: "Review Markdown" }).value;
  expect(markdown).toContain("Evidence missing");
  expect(markdown).toContain("Matched expectation");
  for (const privateField of [context.target.name, context.commitUrl, "/example-catalog", "Open fixture catalog", "Fixture item appeared"]) {
    expect(markdown).not.toContain(privateField);
  }

  const createObjectURL = vi.fn((_blob: FixtureBlob) => "blob:fixture");
  const revokeObjectURL = vi.fn();
  vi.stubGlobal("Blob", FixtureBlob);
  vi.stubGlobal("URL", { createObjectURL, revokeObjectURL });
  const downloads: HTMLAnchorElement[] = [];
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
    downloads.push(this);
  });
  vi.useFakeTimers();
  fireEvent.click(screen.getByRole("button", { name: "Download review and remaining checks" }));
  expect(downloads[0]?.download).toBe("veydris-local-review.json");
  expect(downloads[0]?.getAttribute("href")).toBe("blob:fixture");
  const [blob] = createObjectURL.mock.calls[0];
  expect(blob.type).toBe("application/json");
  expect(JSON.parse(await blob.text())).toMatchObject({
    context,
    evidence: {
      current: { path: "/example-catalog", stopped: false }, limit: null, outcome: "passed",
      journey: "Open fixture catalog", observation: "Fixture item appeared",
    },
    result: { verdict: "Evidence missing", blockers: [], gaps: [expect.stringContaining("maximum acceptable P95")] },
  });
  vi.runOnlyPendingTimers();
  expect(revokeObjectURL).toHaveBeenCalledWith("blob:fixture");
});
