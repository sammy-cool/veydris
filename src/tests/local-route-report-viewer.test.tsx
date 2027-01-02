// @vitest-environment jsdom
import { File as FixtureFile } from "node:buffer";
import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { LocalRouteReportViewer } from "@/components/website-check/LocalRouteReport";
import type { LocalRouteReport } from "@/lib/website-check/localRouteReport";

const currentLabel = "Open a local route report";
const earlierLabel = "Earlier report from the same app";
const fileError = "Choose a local route report created with --json, up to 16 KiB.";

const current: LocalRouteReport = {
  format: "veydris-local-routes-1",
  measuredAt: "2027-01-02T12:00:00.000Z",
  skipped: 3,
  remaining: 2,
  rows: [
    { path: "/always-up", status: 200, html: true },
    { path: "/catalog", status: 503, html: false },
    { path: "/pricing", status: 200, html: true },
    { path: "/throttled", status: 429, html: false },
  ],
};

const earlier: LocalRouteReport = {
  ...current,
  measuredAt: "2027-01-01T12:00:00.000Z",
  remaining: 0,
  rows: [
    { path: "/always-up", status: 200, html: true },
    { path: "/catalog", status: 200, html: true },
    { path: "/pricing", status: 404, html: false },
    { path: "/throttled", status: "Unavailable", html: false },
    { path: "/retired", status: 200, html: true },
  ],
};

function reportFile(report: LocalRouteReport) {
  return new FixtureFile([JSON.stringify(report)], "local-routes.json", { type: "application/json" });
}

function selectFile(label: string, file: FixtureFile) {
  fireEvent.change(screen.getByLabelText(label), { target: { files: [file] } });
}

async function openCurrent(report = current) {
  selectFile(currentLabel, reportFile(report));
  return screen.findByRole("region", { name: "Local route results" });
}

async function openComparison(report = earlier) {
  selectFile(earlierLabel, reportFile(report));
  return screen.findByRole("region", { name: "Route comparison" });
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

it("reads a local report and shows its scope, first finding, and individual route results", async () => {
  render(<LocalRouteReportViewer />);
  const input = screen.getByLabelText<HTMLInputElement>(currentLabel);
  expect(input.disabled).toBe(false);
  expect(input.accept).toBe(".json,application/json");
  expect(screen.getByText("The file stays in this browser.")).toBeTruthy();
  expect(screen.queryByRole("region")).toBeNull();

  const result = within(await openCurrent());
  expect(result.getByText("Sat, 02 Jan 2027 12:00:00 GMT").getAttribute("datetime")).toBe(current.measuredAt);
  expect(result.getByText("2 of 4 checked routes returned HTML.")).toBeTruthy();
  expect(result.getByText("Excluded sitemap entries: 3. Eligible routes unchecked: 2.")).toBeTruthy();
  expect(result.getByText("Start here").parentElement?.textContent).toBe(
    "Start here /catalog · Check why this public route returned a non-success status.",
  );
  fireEvent.click(result.getByText("See checked routes"));
  expect(result.getAllByRole("listitem").map(row => row.textContent)).toEqual([
    "/always-up · 200 · HTML response",
    "/catalog · 503 · Check why this public route returned a non-success status.",
    "/pricing · 200 · HTML response",
    "/throttled · 429 · Rate limited. Wait before rechecking.",
  ]);

  fireEvent.change(input, { target: { files: [] } });
  expect(screen.getByRole("region", { name: "Local route results" })).toBeTruthy();
  expect(screen.queryByRole("alert")).toBeNull();
  expect(screen.queryByRole("status")).toBeNull();
});

it("rejects an oversized file before reading it and accepts a report at the size limit", async () => {
  render(<LocalRouteReportViewer />);
  const json = JSON.stringify(current);
  const oversized = new FixtureFile([json.padEnd(16 * 1024 + 1)], "large.json");
  const read = vi.spyOn(oversized, "text");
  selectFile(currentLabel, oversized);
  expect((await screen.findByRole("alert")).textContent).toBe(fileError);
  expect(read).not.toHaveBeenCalled();

  selectFile(currentLabel, new FixtureFile([json.padEnd(16 * 1024)], "at-limit.json"));
  expect(await screen.findByRole("region", { name: "Local route results" })).toBeTruthy();
  expect(screen.queryByRole("alert")).toBeNull();
});

it("withdraws the previous result while reading a replacement and recovers after malformed JSON", async () => {
  render(<LocalRouteReportViewer />);
  const original = reportFile(current);
  selectFile(currentLabel, original);
  await screen.findByRole("region", { name: "Local route results" });

  const pending = Promise.withResolvers<string>();
  const malformed = new FixtureFile(["{"], "malformed.json");
  vi.spyOn(malformed, "text").mockReturnValue(pending.promise);
  selectFile(currentLabel, malformed);
  expect(screen.getByRole("status").textContent).toBe("Reading report…");
  expect(screen.queryByRole("region")).toBeNull();

  await act(async () => pending.resolve("{"));
  expect(screen.getByRole("alert").textContent).toBe(fileError);
  expect(screen.queryByRole("status")).toBeNull();
  expect(screen.queryByRole("region")).toBeNull();

  selectFile(currentLabel, original);
  expect(await screen.findByRole("region", { name: "Local route results" })).toBeTruthy();
  expect(screen.queryByRole("alert")).toBeNull();
});

it.each([
  ["a valid result", JSON.stringify(earlier)],
  ["a parse error", "{"],
])("ignores %s from a superseded file while the latest file is still reading", async (_outcome, oldContents) => {
  render(<LocalRouteReportViewer />);
  const oldRead = Promise.withResolvers<string>();
  const newRead = Promise.withResolvers<string>();
  const oldFile = reportFile(earlier);
  const newFile = reportFile(current);
  vi.spyOn(oldFile, "text").mockReturnValue(oldRead.promise);
  vi.spyOn(newFile, "text").mockReturnValue(newRead.promise);
  selectFile(currentLabel, oldFile);
  selectFile(currentLabel, newFile);

  await act(async () => oldRead.resolve(oldContents));
  expect(screen.getByRole("status").textContent).toBe("Reading report…");
  expect(screen.queryByRole("alert")).toBeNull();
  expect(screen.queryByRole("region")).toBeNull();

  await act(async () => newRead.resolve(JSON.stringify(current)));
  expect(screen.getByText("2 of 4 checked routes returned HTML.")).toBeTruthy();
  expect(screen.queryByRole("status")).toBeNull();
});

it("compares matching routes and leaves absent or unavailable observations inconclusive", async () => {
  render(<LocalRouteReportViewer />);
  await openCurrent();
  fireEvent.click(screen.getByText("Compare with an earlier run"));

  const comparison = within(await openComparison());
  expect(comparison.getByText("Fri, 01 Jan 2027 12:00:00 GMT").getAttribute("datetime")).toBe(earlier.measuredAt);
  expect(comparison.getByText("1 regressed · 1 recovered · 2 with missing evidence")).toBeTruthy();
  expect(comparison.getByText("Start here").parentElement?.textContent).toBe(
    "Start here /catalog lost its successful HTML response.",
  );
  expect(comparison.getAllByRole("listitem").map(row => row.textContent)).toEqual([
    "/catalog · regressed · 200 HTML → 503",
    "/pricing · recovered · 404 → 200 HTML",
    "/throttled · missing evidence · Unavailable → 429",
    "/retired · missing evidence · 200 HTML → Not checked",
  ]);
});

it.each([current.measuredAt, "2027-01-03T12:00:00.000Z"])(
  "rejects a baseline dated %s and allows a strictly earlier replacement",
  async measuredAt => {
    render(<LocalRouteReportViewer />);
    await openCurrent();
    fireEvent.click(screen.getByText("Compare with an earlier run"));
    selectFile(earlierLabel, reportFile({ ...earlier, measuredAt }));
    expect((await screen.findByRole("alert")).textContent).toBe("Choose a report from before the current run.");
    expect(screen.queryByRole("region", { name: "Route comparison" })).toBeNull();

    expect(await openComparison()).toBeTruthy();
    expect(screen.queryByRole("alert")).toBeNull();
  },
);

it("withdraws a comparison on a failed baseline replacement and keeps the current result available", async () => {
  render(<LocalRouteReportViewer />);
  await openCurrent();
  fireEvent.click(screen.getByText("Compare with an earlier run"));
  await openComparison();

  const pending = Promise.withResolvers<string>();
  const unreadable = reportFile(earlier);
  vi.spyOn(unreadable, "text").mockReturnValue(pending.promise);
  selectFile(earlierLabel, unreadable);
  expect(screen.getByRole("status").textContent).toBe("Reading earlier report…");
  expect(screen.queryByRole("region", { name: "Route comparison" })).toBeNull();
  expect(screen.getByRole("region", { name: "Local route results" })).toBeTruthy();

  await act(async () => pending.reject(new Error("File is unreadable")));
  expect(screen.getByRole("alert").textContent).toBe(fileError);
  expect(screen.queryByRole("status")).toBeNull();
  expect(await openComparison()).toBeTruthy();
  expect(screen.queryByRole("alert")).toBeNull();
});

it("shows sitemap guidance and an empty comparison when neither report checked any routes", async () => {
  render(<LocalRouteReportViewer />);
  const result = within(await openCurrent({ ...current, rows: [], remaining: 0 }));
  expect(result.getByText("0 of 0 checked routes returned HTML.")).toBeTruthy();
  expect(result.getByText(/Check the sitemap origin/).textContent).toContain("--canonical-origin");
  fireEvent.click(result.getByText("Compare with an earlier run"));

  const comparison = within(await openComparison({ ...earlier, rows: [] }));
  expect(comparison.getByText("Neither report contains checked routes.")).toBeTruthy();
  expect(comparison.queryByText("Start here")).toBeNull();
  expect(comparison.queryByRole("listitem")).toBeNull();
});

it("copies the current Markdown summary and gives feedback for success and clipboard denial", async () => {
  const pending = Promise.withResolvers<void>();
  const writeText = vi.fn<(text: string) => Promise<void>>()
    .mockReturnValueOnce(pending.promise)
    .mockRejectedValueOnce(new Error("Clipboard denied"));
  vi.stubGlobal("navigator", { clipboard: { writeText } });
  render(<LocalRouteReportViewer />);

  const result = within(await openCurrent());
  const button = result.getByRole("button", { name: "Copy Markdown summary" });
  fireEvent.click(button);
  expect(writeText).toHaveBeenCalledExactlyOnceWith(expect.stringContaining("HTML responses: 2/4"));
  expect(writeText.mock.calls[0][0]).toContain("**Start here** · `/catalog`");
  expect(result.queryByRole("status")).toBeNull();
  await act(async () => pending.resolve());
  expect(result.getByRole("status").textContent).toBe("Summary copied.");

  fireEvent.click(button);
  expect(await result.findByText("Copy unavailable. Use the Markdown printed by the command.")).toBeTruthy();
});

it("copies comparison Markdown and clears the copy feedback when a new baseline is opened", async () => {
  const writeText = vi.fn<(text: string) => Promise<void>>()
    .mockResolvedValueOnce(undefined)
    .mockRejectedValueOnce(new Error("Clipboard denied"));
  vi.stubGlobal("navigator", { clipboard: { writeText } });
  render(<LocalRouteReportViewer />);
  await openCurrent();
  fireEvent.click(screen.getByText("Compare with an earlier run"));

  const comparison = within(await openComparison());
  fireEvent.click(comparison.getByRole("button", { name: "Copy comparison" }));
  expect((await comparison.findByRole("status")).textContent).toBe("Comparison copied.");
  expect(writeText).toHaveBeenCalledExactlyOnceWith(expect.stringContaining("| `/catalog` | 200 HTML | 503 | regressed |"));
  expect(writeText.mock.calls[0][0]).toContain("1 regressed · 1 recovered · 2 with missing evidence");

  const replacement = within(await openComparison({ ...earlier, measuredAt: "2027-01-01T13:00:00.000Z" }));
  expect(replacement.queryByRole("status")).toBeNull();
  fireEvent.click(replacement.getByRole("button", { name: "Copy comparison" }));
  expect((await replacement.findByRole("status")).textContent).toBe("Copy unavailable. Review the comparison above.");
});
