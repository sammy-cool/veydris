// @vitest-environment jsdom

import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { TelemetryLogsViewer } from "@/components/stress/TelemetryLogsViewer";
import type { StressTelemetryLogEntry } from "@/lib/stress/types";
import { captureWorkspaceDownload } from "./fixtures/workspace-screen";

const phases = ["WARMUP", "BASELINE", "SURGE", "DRAIN", "COOLDOWN"] as const;
const logs: StressTelemetryLogEntry[] = phases.map((phase, index) => ({
  timestamp: new Date(index * 1000).toISOString(), second: index, phase, geoRegion: "GLOBAL_MIX",
  activeWorkers: index + 1, dispatchedRps: 10, p95LatencyMs: 25, status2xx: index,
  status4xx: index === 1 ? 2 : 0, status5xx: index === 3 ? 1 : 0,
  burnRate: 0, logMessage: `Fixture ${phase.toLowerCase()} throughput`,
}));

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

it("intersects phase and normalized search and exposes the active filter to assistive technology", () => {
  render(<TelemetryLogsViewer logs={logs} />);
  const filter = screen.getByRole("textbox", { name: "Filter telemetry logs" });
  const phase = screen.getByRole("button", { name: "BASELINE" });
  fireEvent.click(phase);
  expect(phase.getAttribute("aria-pressed")).toBe("true");
  expect(screen.getByRole("button", { name: "ALL" }).getAttribute("aria-pressed")).toBe("false");
  fireEvent.change(filter, { target: { value: "  THROUGHPUT  " } });
  expect(screen.getByText("T+1s")).toBeTruthy();
  expect(screen.queryByText("T+0s")).toBeNull();
  fireEvent.change(filter, { target: { value: "drain" } });
  expect(screen.getByText(/No telemetry logs match/)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "ALL" }));
  expect(screen.getByText("T+3s")).toBeTruthy();
  expect(screen.queryByText("T+1s")).toBeNull();
});

it("exports every synthetic bucket in order even when the visible list is filtered", async () => {
  const { create, filenames, revoke } = captureWorkspaceDownload();
  render(<TelemetryLogsViewer logs={logs} />);
  expect(screen.getByText(/Synthetic time buckets/)).toBeTruthy();
  expect(screen.getByText("4xx:2")).toBeTruthy();
  expect(screen.getByText("5xx:1")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "COOLDOWN" }));
  expect(screen.queryByText("T+0s")).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Export NDJSON" }));
  expect(filenames).toEqual([expect.stringMatching(/^veydris-telemetry-stream-\d+\.ndjson$/)]);
  const blob = create.mock.calls[0][0];
  expect(blob.type).toContain("application/x-ndjson");
  expect((await blob.text()).split("\n").map(line => JSON.parse(line))).toEqual(logs);
  expect(revoke).toHaveBeenCalledWith("blob:fixture-export");
});

it("only confirms clipboard success and resets that confirmation after the display interval", async () => {
  vi.useFakeTimers();
  const writeText = vi.fn().mockRejectedValueOnce(new Error("Clipboard blocked")).mockResolvedValue(undefined);
  vi.stubGlobal("navigator", { clipboard: { writeText } });
  render(<TelemetryLogsViewer logs={logs} />);
  const copy = screen.getByRole("button", { name: "Copy Logs" });
  await act(async () => fireEvent.click(copy));
  expect(screen.queryByRole("button", { name: "Copied" })).toBeNull();
  await act(async () => fireEvent.click(copy));
  expect(screen.getByRole("button", { name: "Copied" })).toBeTruthy();
  expect(writeText).toHaveBeenLastCalledWith(logs.map(log => log.logMessage).join("\n"));
  await act(async () => vi.advanceTimersByTimeAsync(2000));
  expect(screen.getByRole("button", { name: "Copy Logs" })).toBeTruthy();
});
