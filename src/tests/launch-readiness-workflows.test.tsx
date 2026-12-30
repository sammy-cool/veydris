// @vitest-environment jsdom

import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { LaunchReadinessPlanner } from "@/components/stress/LaunchReadinessPlanner";
import { captureWorkspaceDownload } from "./fixtures/workspace-screen";

const exportLabel = "Export observation and decision (JSON)";
const source = "Local fixture / staging / cart revision 42 / 2026-12-30";

function fill() {
  const demand = within(screen.getByRole("region", { name: "Demand assumptions" }));
  const observed = within(screen.getByRole("region", { name: "Measured observations" }));
  for (const [name, value] of [[/Peak visits/, "60"], [/In-scope requests/, "2"], [/Required observation/, "30"]] as const) {
    fireEvent.change(demand.getByRole("spinbutton", { name }), { target: { value } });
  }
  for (const [name, value] of [[/Observed duration/, "60"], [/Completed request attempts/, "600"], [/Failed attempts/, "0"], [/Reported P95/, "42"]] as const) {
    fireEvent.change(observed.getByRole("spinbutton", { name }), { target: { value } });
  }
  fireEvent.change(observed.getByRole("textbox", { name: /Evidence reference/ }), { target: { value: source } });
  return observed;
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

it("exports the reviewed manual observation and exact local decision", async () => {
  vi.useFakeTimers();
  const download = captureWorkspaceDownload();
  const fetch = vi.fn();
  vi.stubGlobal("fetch", fetch);
  render(<LaunchReadinessPlanner />);
  const observations = fill();
  fireEvent.click(observations.getByRole("radio", { name: "No, checked the report" }));
  fireEvent.change(observations.getByRole("combobox", { name: /Application-level checks/ }), { target: { value: "passed" } });
  fireEvent.click(observations.getByRole("checkbox", { name: /I reviewed the workload/ }));
  expect(screen.getByText("Criteria met for this observation")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: exportLabel }));
  const blob = download.create.mock.calls[0][0];
  expect(JSON.parse(await blob.text())).toMatchObject({
    schema: "veydris.launch-readiness.v1", provenance: "USER_SUPPLIED_OBSERVATION",
    run: { source, representative: true, p95Ms: 42, completed: 600 },
    result: { verdict: "MET_FOR_RUN", throughput: 10, successPct: 100 },
  });
  expect(download.filenames).toEqual(["veydris-launch-readiness.json"]);
  await act(() => vi.advanceTimersByTimeAsync(1000));
  expect(download.revoke).toHaveBeenCalledExactlyOnceWith("blob:fixture-export");
  expect(fetch).not.toHaveBeenCalled();
});

it("reports a failed application check even while other evidence remains unknown", () => {
  render(<LaunchReadinessPlanner />);
  const observations = fill();
  const verdict = within(screen.getByRole("region", { name: "Readiness decision" }));
  expect(verdict.getByText("Evidence incomplete")).toBeTruthy();
  expect(verdict.getAllByText("Unknown").length).toBeGreaterThan(0);
  fireEvent.change(observations.getByRole("combobox", { name: /Application-level checks/ }), { target: { value: "failed" } });
  expect(verdict.getByText("Criteria not met")).toBeTruthy();
  expect(verdict.getByText("Not met")).toBeTruthy();
});

it("withdraws an export after the completed-attempt count becomes invalid", () => {
  render(<LaunchReadinessPlanner />);
  const observations = fill();
  expect(screen.getByRole("button", { name: exportLabel })).toBeTruthy();
  fireEvent.change(observations.getByRole("spinbutton", { name: /Completed request attempts/ }), { target: { value: "2.5" } });
  expect(screen.queryByRole("button", { name: exportLabel })).toBeNull();
  expect(observations.getByRole<HTMLInputElement>("checkbox", { name: /I reviewed the workload/ }).disabled).toBe(true);
});
