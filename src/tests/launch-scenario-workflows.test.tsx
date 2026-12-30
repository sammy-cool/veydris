// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { LaunchScenarioAssessment } from "@/components/stress/LaunchScenarioAssessment";
import { EngineeringReview } from "@/components/stress/EngineeringReview";
import type { LaunchPlan } from "@/lib/stress/launchReadiness";
import { captureWorkspaceDownload, stubWorkspaceFetch } from "./fixtures/workspace-screen";

const plan: LaunchPlan = {
  peakVisitsPerMinute: 600, requestsPerVisit: 4, headroomMultiplier: 1.5,
  p95LimitMs: 500, successTargetPct: 99.9, minimumDurationSec: 60,
};
const release = "build-42 / staging / catalog";
const scenarios = ["Normal traffic", "Expected peak", "Burst", "Endurance", "Post-load observation"];

function summary(index: number, durationSec = 60, rate = 100, p95Ms = 250) {
  const count = durationSec * rate;
  return JSON.stringify({
    version: "1.0.0",
    metadata: { k6Version: "2.2.0", generatedAt: `2026-12-01T00:0${index}:00Z` },
    config: { execution: "local", duration: durationSec },
    results: {
      metrics: [
        { name: "http_reqs", type: "counter", contains: "default", values: { count } },
        { name: "http_req_failed", type: "rate", contains: "default", values: { matches: 0, total: count, rate: 0 } },
        { name: "http_req_duration", type: "trend", contains: "time", values: { "p(95)": p95Ms } },
        { name: "dropped_iterations", type: "counter", contains: "default", values: { count: 0 } },
      ],
      checks: { metrics: [{ name: "checks_failed", type: "rate", contains: "default", values: { matches: 0, total: count, rate: 0 } }] },
    },
  });
}
function scenarioArea() {
  return within(screen.getByRole("region", { name: "Multi-scenario launch assessment" }));
}
function openScenario(name: string) {
  const row = scenarioArea().getByText(name).closest("details")!;
  fireEvent.click(row.querySelector("summary")!);
  return within(row);
}
function setValue(area: ReturnType<typeof within>, label: RegExp, value: string) {
  fireEvent.change(area.getByLabelText(label), { target: { value } });
}
function upload(area: ReturnType<typeof within>, file: File) {
  fireEvent.change(area.getByLabelText(/k6 summary/), { target: { files: [file] } });
}
async function review(name: string, index: number, options: { file?: string; p95Ms?: number } = {}) {
  const row = openScenario(name);
  const duration = name === "Endurance" ? 120 : 60;
  if (name !== "Expected peak") {
    setValue(row, /Minimum completed requests/, name === "Burst" ? "80" : "40");
    setValue(row, /Minimum observation/, String(duration));
  }
  upload(row, new File([options.file ?? summary(index, duration, 100, options.p95Ms)], "observation.json"));
  await row.findByText(/report generated/);
  setValue(row, /Original report and workload reference/, `Reviewed fixture ${index}`);
  fireEvent.click(row.getByRole("checkbox", { name: /reviewed the original report/ }));
  return row;
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

it("reviews five separate windows and exports an unverified assessment for the stated release", async () => {
  const network = stubWorkspaceFetch(() => undefined);
  const { create, filenames } = captureWorkspaceDownload();
  render(<LaunchScenarioAssessment plan={plan} />);
  const area = scenarioArea();
  setValue(area, /Release scope/, release);
  for (const [index, scenario] of scenarios.entries()) await review(scenario, index);
  expect(area.getByText("5 of 5 met · 0 not met · 0 incomplete")).toBeTruthy();
  expect(area.getByText(/Peak target: 60 requests\/s for at least 60 seconds/)).toBeTruthy();
  fireEvent.click(area.getByRole("button", { name: "Export scenario assessment (JSON)" }));
  expect(filenames).toEqual(["veydris-scenario-assessment.json"]);
  const exported = JSON.parse(await create.mock.calls[0][0].text());
  expect(exported).toMatchObject({
    schema: "veydris.scenario-assessment.v1", provenance: "USER_IMPORTED_UNVERIFIED_SUMMARIES",
    scope: release, plan, result: { verdict: "MET_FOR_SCENARIOS", met: 5 },
    evidence: { baseline: { reviewed: true, reference: "Reviewed fixture 0" }, recovery: { reviewed: true } },
  });
  expect(network.fetch).not.toHaveBeenCalled();
});

it("requires fresh acknowledgement after editing the release scope and removes a selected report", async () => {
  render(<LaunchScenarioAssessment plan={plan} />);
  const area = scenarioArea();
  setValue(area, /Release scope/, release);
  const row = await review("Normal traffic", 0);
  expect(area.getByText("1 of 5 met · 0 not met · 4 incomplete")).toBeTruthy();
  setValue(area, /Release scope/, "build-43 / staging / catalog");
  expect(row.getByRole<HTMLInputElement>("checkbox").checked).toBe(false);
  expect(area.getByText("0 of 5 met · 0 not met · 5 incomplete")).toBeTruthy();
  fireEvent.click(row.getByRole("button", { name: "Remove this report" }));
  expect(row.queryByText(/report generated/)).toBeNull();
  expect(row.getByText("Import a separate measured summary for this observation.")).toBeTruthy();
});

it("rejects a duplicate summary across scenarios and keeps a known failing observation visible", async () => {
  render(<LaunchScenarioAssessment plan={plan} />);
  const area = scenarioArea();
  setValue(area, /Release scope/, release);
  const first = summary(0);
  const baseline = await review("Normal traffic", 0, { file: first });
  const peak = await review("Expected peak", 1, { file: first });
  expect(baseline.getByText(/same extracted report/)).toBeTruthy();
  expect(peak.getByText(/same extracted report/)).toBeTruthy();
  const burst = await review("Burst", 2, { p95Ms: 900 });
  expect(burst.getByText(/P95 request latency: Not met/)).toBeTruthy();
  expect(area.getByText("0 of 5 met · 1 not met · 4 incomplete")).toBeTruthy();
});

it("rejects an oversized replacement before reading it and clears previous evidence", async () => {
  render(<LaunchScenarioAssessment plan={plan} />);
  const area = scenarioArea();
  setValue(area, /Release scope/, release);
  const row = await review("Normal traffic", 0);
  const file = new File(["fixture"], "large.json", { type: "application/json" });
  Object.defineProperty(file, "size", { value: 1024 * 1024 + 1 });
  const text = vi.spyOn(file, "text");
  upload(row, file);
  expect((await row.findByRole("alert")).textContent).toContain("Summary exceeds the 1 MiB import limit");
  expect(text).not.toHaveBeenCalled();
  expect(row.queryByRole("checkbox")).toBeNull();
  expect(area.getByText("0 of 5 met · 0 not met · 5 incomplete")).toBeTruthy();
});

it("captures only evidence with a matching engineering release scope", async () => {
  render(<EngineeringReview plan={plan}><LaunchScenarioAssessment plan={plan} /></EngineeringReview>);
  const area = scenarioArea();
  const capture = area.getByRole<HTMLButtonElement>("button", { name: "Capture launch observations for engineering review" });
  setValue(area, /Release scope/, release);
  expect(capture.disabled).toBe(true);
  const engineering = within(screen.getByRole("region", { name: "Engineering release review" }));
  setValue(engineering, /Release scope/, release);
  await review("Normal traffic", 0);
  expect(capture.disabled).toBe(false);
  fireEvent.click(capture);
  expect(await area.findByText(/Last snapshot/)).toBeTruthy();
  expect(within(screen.getByRole("region", { name: "Engineering review decision" })).getByText("1 met; 0 not met; 4 incomplete.")).toBeTruthy();
});
