// @vitest-environment jsdom

import { Blob as NodeBlob } from "node:buffer";
import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { InfrastructureReview } from "@/components/stress/InfrastructureReview";
import { K6TimelineReview } from "@/components/stress/K6TimelineReview";
import { LIVE_K6_POLL_MS, MAX_K6_TIMELINE_BYTES, parseK6Timeline } from "@/lib/stress/k6Timeline";
import { captureWorkspaceDownload } from "./fixtures/workspace-screen";

const plan = { peakVisitsPerMinute: 120, requestsPerVisit: 2, headroomMultiplier: 1.5,
  p95LimitMs: 120, successTargetPct: 99, minimumDurationSec: 30 };
const timestamp = "2026-12-01T00:01:00Z";
const point = JSON.stringify({ type: "Point", metric: "http_reqs", data: { time: timestamp, value: 21 } }) + "\n";

function cpuReport() {
  const values = [[Date.parse(timestamp) / 1000, "0.2"]];
  return new NodeBlob([JSON.stringify({
    status: "success", data: { resultType: "matrix", result: [{ metric: { instance: "private-host" }, values }] },
  })]);
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

function importFile(content: string) {
  const bytes = new NodeBlob([content]);
  fireEvent.change(screen.getByLabelText(/k6 JSON output \(up to/), { target: { files: [bytes] } });
}

it("exports completed local timeline evidence and clears it when resizing the analysis windows", async () => {
  vi.useFakeTimers();
  const download = captureWorkspaceDownload();
  render(<K6TimelineReview plan={plan} />);
  await act(async () => importFile(point));
  expect(screen.getByRole("region", { name: "Recorded metric windows" })).toBeTruthy();
  expect(screen.getByRole("cell", { name: "21" })).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Export window evidence (JSON)" }));
  expect(download.filenames).toEqual(["veydris-k6-timeline.json"]);
  const evidence = JSON.parse(await download.create.mock.calls[0][0].text());
  expect(evidence).toMatchObject({
    schema: "veydris.k6-timeline.v1", liveSnapshot: null, timeline: { windowSeconds: 60, windows: [{ requests: 21 }] },
  });
  await act(() => vi.advanceTimersByTimeAsync(1000));
  expect(download.revoke).toHaveBeenCalledExactlyOnceWith("blob:fixture-export");
  fireEvent.change(screen.getByRole("combobox", { name: /Window duration/ }), { target: { value: "10" } });
  expect(screen.queryByRole("button", { name: "Export window evidence (JSON)" })).toBeNull();
});

it("reports malformed local data and accepts a corrected recording", async () => {
  render(<K6TimelineReview plan={plan} />);
  importFile("{incomplete");
  expect(await screen.findByRole("alert")).toBeTruthy();
  importFile(point);
  expect(await screen.findByRole("cell", { name: "21" })).toBeTruthy();
  expect(screen.queryByRole("alert")).toBeNull();
});

it("preserves explicit watcher status through selection, write races and stop", async () => {
  vi.useFakeTimers();
  const selection = Promise.withResolvers<{ getFile: () => Promise<Blob> }[]>();
  const read = vi.fn<() => Promise<Blob>>()
    .mockResolvedValueOnce(new NodeBlob([point]) as Blob)
    .mockRejectedValueOnce(new DOMException("File changed", "NotReadableError"));
  vi.stubGlobal("isSecureContext", true);
  vi.stubGlobal("showOpenFilePicker", vi.fn(() => selection.promise));
  render(<K6TimelineReview plan={plan} />);
  fireEvent.click(screen.getByRole("button", { name: "Watch local recording" }));
  expect(screen.getByText("Choose a local file.")).toBeTruthy();
  await act(() => selection.resolve([{ getFile: read }]));
  expect(screen.getByText("Watching file; test execution status unknown.")).toBeTruthy();
  await act(() => vi.advanceTimersByTimeAsync(LIVE_K6_POLL_MS));
  expect(screen.getByText("Refresh delayed; snapshot may be stale.")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Stop watching" }));
  expect(screen.getByText("Not watching; displayed evidence is historical.")).toBeTruthy();
  expect(screen.getByRole("cell", { name: "21" })).toBeTruthy();
  await act(() => vi.advanceTimersByTimeAsync(LIVE_K6_POLL_MS));
  expect(read).toHaveBeenCalledTimes(2);
});

it("drops a pending import when the requested window size changes", async () => {
  const bytes = Promise.withResolvers<ArrayBuffer>();
  render(<K6TimelineReview plan={plan} />);
  fireEvent.change(screen.getByLabelText(/k6 JSON output \(up to/), {
    target: { files: [{ size: point.length, arrayBuffer: () => bytes.promise }] },
  });
  expect(screen.getByText("Reading recording…")).toBeTruthy();
  fireEvent.change(screen.getByRole("combobox", { name: /Window duration/ }), { target: { value: "10" } });
  await act(() => bytes.resolve(new TextEncoder().encode(point).buffer));
  expect(screen.queryByRole("region", { name: "Recorded metric windows" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Export window evidence (JSON)" })).toBeNull();
});

it("rejects an oversized local recording before reading its bytes", async () => {
  const arrayBuffer = vi.fn();
  render(<K6TimelineReview plan={plan} />);
  fireEvent.change(screen.getByLabelText(/k6 JSON output \(up to/), {
    target: { files: [{ size: MAX_K6_TIMELINE_BYTES + 1, arrayBuffer }] },
  });
  expect((await screen.findByRole("alert")).textContent).toContain("at most 5 MiB");
  expect(arrayBuffer).not.toHaveBeenCalled();
  expect(screen.queryByRole("button", { name: "Export window evidence (JSON)" })).toBeNull();
});

it("labels watched evidence and exports its reported failure rate", async () => {
  vi.useFakeTimers();
  const download = captureWorkspaceDownload();
  const failure = JSON.stringify({ type: "Point", metric: "http_req_failed", data: { time: "2026-12-01T00:01:00Z", value: 1 } }) + "\n";
  vi.stubGlobal("isSecureContext", true);
  vi.stubGlobal("showOpenFilePicker", vi.fn(async () => [{ getFile: async () => new NodeBlob([point, failure, '{"type":']) }]));
  render(<K6TimelineReview plan={plan} />);
  await act(async () => fireEvent.click(screen.getByRole("button", { name: "Watch local recording" })));
  expect(screen.getByText("100%")).toBeTruthy();
  expect(screen.queryByRole("region", { name: "Infrastructure evidence review" })).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Stop watching" }));
  fireEvent.click(screen.getByRole("button", { name: "Export window evidence (JSON)" }));
  expect(download.filenames).toEqual(["veydris-k6-timeline.json"]);
  expect(JSON.parse(await download.create.mock.calls[0][0].text())).toMatchObject({
    timeline: { windows: [{ requests: 21, failed: 1, failureSamples: 1, failurePct: 100 }] },
    liveSnapshot: { status: "stopped", pendingBytes: 8 },
  });
  await act(() => vi.advanceTimersByTimeAsync(1000));
});

it("can clear a watched file before the first complete metric arrives", async () => {
  vi.useFakeTimers();
  const read = vi.fn(async () => new NodeBlob(['{"type":']));
  vi.stubGlobal("isSecureContext", true);
  vi.stubGlobal("showOpenFilePicker", vi.fn(async () => [{ getFile: read }]));
  render(<K6TimelineReview plan={plan} />);
  await act(async () => fireEvent.click(screen.getByRole("button", { name: "Watch local recording" })));
  expect(screen.getByText(/Waiting for supported complete metric records/)).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Export window evidence (JSON)" })).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Clear recording" }));
  expect(screen.queryByText(/Waiting for supported complete metric records/)).toBeNull();
  await act(() => vi.advanceTimersByTimeAsync(LIVE_K6_POLL_MS));
  expect(read).toHaveBeenCalledOnce();
});

it("keeps the newest resource report when an older import fails after replacement", async () => {
  const pending = Promise.withResolvers<ArrayBuffer>();
  render(<InfrastructureReview timeline={parseK6Timeline(point, 60)} plan={plan} />);
  const area = within(screen.getByRole("region", { name: "Infrastructure evidence review" }));
  const picker = area.getByLabelText(/Prometheus range response/);
  fireEvent.change(picker, { target: { files: [{ size: 18, arrayBuffer: () => pending.promise }] } });
  expect(area.getByRole("status").textContent).toBe("Reading resource evidence…");
  await act(async () => fireEvent.change(picker, { target: { files: [cpuReport()] } }));
  expect(area.getByText(/1 query evaluation samples imported/)).toBeTruthy();
  await act(async () => pending.reject(new Error("stale file read")));
  expect(area.queryByRole("alert")).toBeNull();
  expect(area.getByText(/1 query evaluation samples imported/)).toBeTruthy();
  fireEvent.click(area.getByRole("button", { name: "Clear resource report" }));
  expect(area.queryByText(/query evaluation samples imported/)).toBeNull();
});

it("reports malformed resource evidence and explains when the launch limit is unavailable", async () => {
  const download = captureWorkspaceDownload();
  render(<InfrastructureReview timeline={parseK6Timeline(point, 60)} plan={{ ...plan, p95LimitMs: NaN }} />);
  const area = within(screen.getByRole("region", { name: "Infrastructure evidence review" }));
  const picker = area.getByLabelText(/Prometheus range response/);
  await act(async () => fireEvent.change(picker, { target: { files: [new NodeBlob(["{truncated"])] } }));
  expect(area.getByRole("alert").textContent).toBe("Unable to read the resource report as JSON.");
  await act(async () => fireEvent.change(picker, { target: { files: [cpuReport()] } }));
  expect(area.queryByRole("alert")).toBeNull();
  fireEvent.change(area.getByRole("spinbutton", { name: /Window P95 latency limit/ }), { target: { value: "120" } });
  fireEvent.change(area.getByRole("spinbutton", { name: /Resource limit/ }), { target: { value: "80" } });
  fireEvent.change(area.getByRole("textbox", { name: /Release scope/ }), { target: { value: "staging" } });
  fireEvent.change(area.getByRole("textbox", { name: /Measurement scope/ }), { target: { value: "CPU utilization over staging pods" } });
  fireEvent.click(area.getByRole("checkbox", { name: /I checked the release scope/ }));
  expect(area.getByText(/P95 limit \(not set\)/)).toBeTruthy();
  expect(area.getByRole("cell", { name: "Unknown / 0" })).toBeTruthy();
  fireEvent.click(area.getByRole("button", { name: "Export infrastructure observation (JSON)" }));
  const data = await download.create.mock.calls[0][0].text();
  expect(data).not.toContain("private-host");
  expect(JSON.parse(data)).toMatchObject({
    scope: "CPU utilization over staging pods",
    releaseScope: "staging",
    windows: [{ p95Ms: null, maxResource: 20, status: "unknown" }],
  });
});
