// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { TrafficEvidence } from "@/app/dashboard/page-checks/TrafficEvidence";
import { localTrafficSchema, summarizeLocalTraffic, type LocalTrafficEvidence } from "@/lib/website-check/localTrafficEvidence";

// Output captured from traffic-smoke-local.mjs against an isolated loopback route.
const mismatch: LocalTrafficEvidence = {
  format: "veydris-traffic-local-1", runnerVersion: 1, startedAt: "2027-01-02T12:12:14.059Z",
  path: "/release-notes", elapsedMs: 1005.2870680000001, stopReason: "mismatch",
  counts: { attempted: 2, completed: 2, matched: 1, failed: 1, cancelled: 0, unsent: 28 },
  attempts: [
    { startedAfterMs: 0.16464899999999716, status: 200, outcome: "matched", durationMs: 34.651752999999985 },
    { startedAfterMs: 1001.4816800000001, status: 200, outcome: "mismatch", durationMs: 3.1716549999998733 },
  ],
};

const cancelledInFlight: LocalTrafficEvidence = {
  format: "veydris-traffic-local-1", runnerVersion: 1, startedAt: "2027-01-02T12:12:18.505Z",
  path: "/release-notes", elapsedMs: 26.014621999999974, stopReason: "cancelled",
  counts: { attempted: 1, completed: 0, matched: 0, failed: 0, cancelled: 1, unsent: 29 },
  attempts: [{ startedAfterMs: 0.24769799999998554, status: 200, outcome: "cancelled", durationMs: 24.00043500000001 }],
};

const cancelledBetween: LocalTrafficEvidence = {
  format: "veydris-traffic-local-1", runnerVersion: 1, startedAt: "2027-01-02T12:12:18.717Z",
  path: "/release-notes", elapsedMs: 171.25593199999997, stopReason: "cancelled",
  counts: { attempted: 1, completed: 1, matched: 1, failed: 0, cancelled: 0, unsent: 29 },
  attempts: [{ startedAfterMs: 0.21231299999999464, status: 200, outcome: "matched", durationMs: 23.826603000000006 }],
};

function importFile(contents: string | Promise<string>, size = 1024) {
  const text = vi.fn(() => Promise.resolve(contents));
  fireEvent.change(screen.getByLabelText("Local traffic JSON"), { target: { files: [{ size, text }] } });
  return text;
}

function open(path = mismatch.path) {
  const view = render(<TrafficEvidence path={path} />);
  view.container.querySelector("details")!.open = true;
  return view;
}

const result = () => screen.queryByRole("region", { name: "Measured traffic result" });

afterEach(cleanup);

it("preserves genuine mismatch and both cancellation shapes, and uses matched latency only", () => {
  const report = localTrafficSchema.parse(mismatch);
  expect(summarizeLocalTraffic(report)).toEqual({
    rate: 2000 / mismatch.elapsedMs, p50: mismatch.attempts[0].durationMs, p95: null,
  });
  expect(localTrafficSchema.parse(cancelledBetween).counts.cancelled).toBe(0);
  expect(summarizeLocalTraffic(localTrafficSchema.parse(cancelledInFlight))).toEqual({ rate: null, p50: null, p95: null });
});

it("accepts wire statuses outside the standard range and a deadline shortened by the send window", () => {
  const report = {
    ...mismatch, stopReason: "http-status",
    attempts: [mismatch.attempts[0], { ...mismatch.attempts[1], outcome: "http-status" }],
  };
  for (const status of [0, 99, 503, 700, 999]) {
    expect(localTrafficSchema.parse({ ...report, attempts: [report.attempts[0], { ...report.attempts[1], status }] })
      .attempts.at(-1)?.status).toBe(status);
  }
  const shortened = { startedAfterMs: 29_950, durationMs: 51, status: null, outcome: "timeout" };
  expect(localTrafficSchema.safeParse({
    ...mismatch, stopReason: "timeout", elapsedMs: 30_002, attempts: [mismatch.attempts[0], shortened],
  }).success).toBe(true);
  expect(localTrafficSchema.safeParse({ ...cancelledBetween, stopReason: "time-limit", elapsedMs: 30_001 }).success)
    .toBe(true);
});

it.each([
  ["overlapping attempts", { ...mismatch, attempts: [{ ...mismatch.attempts[0], durationMs: 1002 }, mismatch.attempts[1]] }],
  ["a mismatch without HTTP 200", { ...mismatch, attempts: [mismatch.attempts[0], { ...mismatch.attempts[1], status: null }] }],
  ["cancellation masking a failure", { ...mismatch, stopReason: "cancelled" }],
  ["time limit masking a cancelled attempt", { ...cancelledInFlight, stopReason: "time-limit", elapsedMs: 30_010 }],
  ["an early time limit", { ...cancelledBetween, stopReason: "time-limit" }],
  ["a cancellation with no attempt", { ...cancelledBetween, attempts: [],
    counts: { attempted: 0, completed: 0, matched: 0, failed: 0, cancelled: 0, unsent: 30 } }],
  ["an early timeout", {
    ...mismatch, stopReason: "timeout", attempts: [mismatch.attempts[0], { ...mismatch.attempts[1], outcome: "timeout" }],
  }],
  ["a reserved route", { ...mismatch, path: "/Admin/health" }],
  ["an unreported status for cancellation", { ...cancelledInFlight, attempts: [{ ...cancelledInFlight.attempts[0], status: 503 }] }],
  ["unrecognized private data", { ...mismatch, expectedBody: "private fixture" }],
])("rejects %s", (_label, report) => {
  expect(localTrafficSchema.safeParse(report).success).toBe(false);
});

it("clears immediately during replacement, rejects invalid and wrong-path files, then allows retry and clear", async () => {
  open();
  importFile(JSON.stringify(mismatch));
  expect((await screen.findByRole("region", { name: "Measured traffic result" })).textContent).toContain("Final attempt recorded HTTP 200.");
  expect(result()?.textContent).toContain("P50 34.65 ms");
  const replacement = Promise.withResolvers<string>();
  importFile(replacement.promise);
  expect(screen.getByRole("status").textContent).toBe("Reading traffic report…");
  expect(result()).toBeNull();
  await act(async () => replacement.resolve("{"));
  expect(screen.getByRole("alert").textContent).toContain("Choose the JSON");
  importFile(JSON.stringify({ ...mismatch, path: "/other" }));
  expect((await screen.findByRole("alert")).textContent).toContain("exact path");
  expect(result()).toBeNull();
  importFile(JSON.stringify(cancelledInFlight));
  await screen.findByRole("button", { name: "Clear traffic report" });
  expect(result()?.textContent).toContain("0 completed, 0 failed, 1 cancelled");
  fireEvent.click(screen.getByRole("button", { name: "Clear traffic report" }));
  expect(result()).toBeNull();
});

it("ignores late reads after replacement, cancellation or path changes", async () => {
  const view = open();
  const old = Promise.withResolvers<string>();
  importFile(old.promise);
  importFile(JSON.stringify(cancelledBetween));
  await screen.findByRole("region", { name: "Measured traffic result" });
  await act(async () => old.resolve(JSON.stringify(mismatch)));
  expect(result()?.textContent).toContain("Stopped by Ctrl+C");

  const cancelled = Promise.withResolvers<string>();
  importFile(cancelled.promise);
  fireEvent.click(screen.getByRole("button", { name: "Cancel import" }));
  await act(async () => cancelled.resolve("{"));
  expect(screen.queryByRole("alert")).toBeNull();
  expect(result()).toBeNull();

  const departing = Promise.withResolvers<string>();
  importFile(departing.promise);
  view.rerender(<TrafficEvidence path="/another" />);
  await act(async () => departing.resolve(JSON.stringify(mismatch)));
  expect(result()).toBeNull();
  expect(screen.queryByRole("alert")).toBeNull();

  view.rerender(<TrafficEvidence path="/login" />);
  expect(screen.queryByLabelText("Local traffic JSON")).toBeNull();
  expect(screen.getByText("The local traffic runner does not support this page path.")).toBeTruthy();
});

it("rejects oversize files before reading and offers a retry after a read error", async () => {
  open();
  expect(importFile("", 16_385)).not.toHaveBeenCalled();
  expect(screen.getByRole("alert").textContent).toContain("16 KiB");
  const read = Promise.withResolvers<string>();
  importFile(read.promise, 16_384);
  await act(async () => read.reject(Error("File read failed")));
  expect(screen.getByRole("alert").textContent).toContain("Choose the file again.");
});
