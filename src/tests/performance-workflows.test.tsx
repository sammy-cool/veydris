// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { captureWorkspaceDownload } from "./fixtures/workspace-screen";
import { LaunchReadinessPlanner } from "@/components/stress/LaunchReadinessPlanner";

const release = "build-42 / staging / checkout";
const network = vi.fn();

function fill(container: ReturnType<typeof within>, label: RegExp, value: string) {
  fireEvent.change(container.getByLabelText(label), { target: { value } });
}

function upload(container: ReturnType<typeof within>, label: RegExp, text: string) {
  const file = new File([text], "fixture.json", { type: "application/json" });
  fireEvent.change(container.getByLabelText(label), { target: { files: [file] } });
}

function scopedRegion(name: string) {
  return within(screen.getByRole("region", { name }));
}

function setDemand() {
  const assumptions = scopedRegion("Demand assumptions");
  fill(assumptions, /Peak visits/, "600");
  fill(assumptions, /In-scope requests/, "4");
  fill(assumptions, /Required observation/, "60");
}

function k6Summary(p95Ms: number, failedChecks = 0) {
  return JSON.stringify({
    version: "1.0.0",
    metadata: { k6Version: "2.2.0", generatedAt: "2026-01-01T00:01:00Z" },
    config: { execution: "local", duration: 60 },
    results: {
      metrics: [
        { name: "http_reqs", type: "counter", contains: "default", values: { count: 3600 } },
        { name: "http_req_failed", type: "rate", contains: "default", values: { matches: 0, total: 3600, rate: 0 } },
        { name: "http_req_duration", type: "trend", contains: "time", values: { "p(95)": p95Ms } },
        { name: "dropped_iterations", type: "counter", contains: "default", values: { count: 0 } },
      ],
      checks: {
        metrics: [{ name: "checks_failed", type: "rate", contains: "default",
          values: { matches: failedChecks, total: 3600, rate: failedChecks / 3600 } }],
      },
    },
  });
}

beforeEach(() => {
  network.mockClear();
  vi.stubGlobal("fetch", network);
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  expect(network).not.toHaveBeenCalled();
});

describe("performance evidence in the launch planner", () => {
  it("uses original application checks independently and discards the previous decision on an invalid replacement", async () => {
    render(<LaunchReadinessPlanner />);
    setDemand();
    const candidate = scopedRegion("Import k6 observations");
    upload(candidate, /Choose the current k6 summary/, k6Summary(380, 2));
    await candidate.findByLabelText(/Tested scope/);
    fill(candidate, /Tested scope/, release);
    fireEvent.click(candidate.getByRole("checkbox", { name: /I reviewed the original report/ }));

    expect(candidate.getByText("Criteria not met")).toBeTruthy();
    expect(candidate.getByText(/HTTP success: 100%/)).toBeTruthy();
    expect(candidate.getByText("2 / 3,600")).toBeTruthy();

    upload(candidate, /Choose the current k6 summary/, "{malformed");
    expect((await candidate.findByRole("alert")).textContent).toBe("The file is not valid JSON.");
    expect(candidate.queryByText("Criteria not met")).toBeNull();
    expect(candidate.queryByRole("button", { name: /Export imported observation/ })).toBeNull();

    upload(candidate, /Choose the current k6 summary/, k6Summary(380));
    await candidate.findByLabelText(/Tested scope/);
    fill(candidate, /Tested scope/, release);
    const reviewed = candidate.getByRole("checkbox", { name: /I reviewed the original report/ }) as HTMLInputElement;
    expect(reviewed.checked).toBe(false);
    expect(candidate.getByText("Evidence incomplete")).toBeTruthy();
    fireEvent.click(reviewed);
    expect(candidate.getByText("Criteria met for this observation")).toBeTruthy();
  });

  it("binds baseline comparability and captured regression evidence to the selected release and plan", async () => {
    render(<LaunchReadinessPlanner />);
    setDemand();
    fill(scopedRegion("Engineering release review"), /^Release scope/, release);
    const candidate = scopedRegion("Import k6 observations");
    upload(candidate, /Choose the current k6 summary/, k6Summary(450));
    await candidate.findByLabelText(/Tested scope/);
    fill(candidate, /Tested scope/, release);

    const comparison = scopedRegion("Compare performance observations");
    upload(comparison, /Previous k6 summary/, k6Summary(400));
    await comparison.findByLabelText(/Baseline revision/);
    fill(comparison, /Baseline revision/, "build-41 / staging / checkout");
    const comparable = comparison.getByRole("checkbox") as HTMLInputElement;
    expect(comparable.disabled).toBe(true);
    expect((comparison.getByRole("button", { name: /Export comparison/ }) as HTMLButtonElement).disabled).toBe(true);

    fireEvent.click(candidate.getByRole("checkbox", { name: /I reviewed the original report/ }));
    expect(comparable.disabled).toBe(false);
    fireEvent.click(comparable);
    expect(comparison.getByText("One or more regression budgets exceeded")).toBeTruthy();
    const { create, filenames } = captureWorkspaceDownload();
    fireEvent.click(candidate.getByRole("button", { name: /Export imported observation/ }));
    fireEvent.click(comparison.getByRole("button", { name: /Export comparison/ }));
    expect(filenames).toEqual(["veydris-k6-evidence.json", "veydris-k6-comparison.json"]);
    expect(JSON.parse(await create.mock.calls[0][0].text())).toMatchObject({
      schema: "veydris.k6-evidence.v1", provenance: "USER_IMPORTED_UNVERIFIED_SUMMARY",
    });
    expect(JSON.parse(await create.mock.calls[1][0].text())).toMatchObject({
      baselineScope: "build-41 / staging / checkout", candidateScope: release, comparable: true,
      provenance: "USER_IMPORTED_UNVERIFIED_SUMMARIES", result: { verdict: "BUDGET_EXCEEDED" },
    });
    fill(comparison, /Maximum P95 increase/, "50");
    expect(comparison.getByText("Observed changes within regression budgets")).toBeTruthy();
    fireEvent.click(comparison.getByRole("button", { name: /Capture deployment regression/ }));
    const decision = scopedRegion("Engineering review decision");
    expect(decision.getByRole("button", { name: /Remove deployment regression snapshot/ })).toBeTruthy();

    fill(scopedRegion("Demand assumptions"), /P95 latency limit/, "390");
    expect(comparable.checked).toBe(false);
    expect(comparable.disabled).toBe(true);
    expect(comparison.getByText("Comparison incomplete")).toBeTruthy();
    expect(decision.getByText(/Launch assumptions changed/i)).toBeTruthy();
    fireEvent.click(comparison.getByRole("button", { name: "Remove baseline" }));
    expect(comparison.queryByLabelText(/Baseline revision/)).toBeNull();
    upload(comparison, /Previous k6 summary/, "{");
    await comparison.findByText(/baseline file is not valid JSON/);
    fireEvent.click(candidate.getByRole("button", { name: "Remove imported report" }));
    expect(candidate.queryByLabelText(/Tested scope/)).toBeNull();
  });

  it("keeps the independent infrastructure view separate from capture under the launch P95 objective", async () => {
    render(<LaunchReadinessPlanner />);
    setDemand();
    fill(scopedRegion("Engineering release review"), /^Release scope/, release);
    const timeline = scopedRegion("Recorded performance timeline");
    const start = Date.parse("2026-01-01T00:00:00Z");
    const points = [1, 11, 21].map((offset) => JSON.stringify({
      type: "Point", metric: "http_req_duration",
      data: { time: new Date(start + offset * 1000).toISOString(), value: 650 },
    }));
    fill(timeline, /Window duration/, "10");
    upload(timeline, /k6 JSON output/, points.join("\n"));
    await timeline.findByRole("region", { name: "Recorded metric windows" });

    const infrastructure = scopedRegion("Infrastructure evidence review");
    upload(infrastructure, /Prometheus range response/, JSON.stringify({
      status: "success", data: { resultType: "matrix", result: [{
        metric: { instance: "removed-fixture-label" },
        values: [[start / 1000 + 1, "0.95"], [start / 1000 + 21, "0.45"]],
      }] },
    }));
    await infrastructure.findByText(/2 query evaluation samples imported/);
    fill(infrastructure, /Window P95 latency limit/, "550");
    fill(infrastructure, /Resource limit/, "80");
    fill(infrastructure, /Release scope/, release);
    fill(infrastructure, /Measurement scope and query meaning/, "CPU ratio from the staging service query");
    fireEvent.click(infrastructure.getByRole("checkbox"));

    expect(infrastructure.getByText(/1 windows with both limits exceeded/)).toBeTruthy();
    expect(infrastructure.getByRole("button", { name: /Export infrastructure observation/ })).toBeTruthy();
    expect(infrastructure.queryByRole("button", { name: /Capture infrastructure/ })).toBeNull();
    const { create, filenames } = captureWorkspaceDownload();
    fireEvent.click(infrastructure.getByRole("button", { name: /Export infrastructure observation/ }));
    expect(filenames).toEqual(["veydris-infrastructure-observation.json"]);
    const exported = await create.mock.calls[0][0].text();
    expect(JSON.parse(exported)).toMatchObject({ releaseScope: release, scopeUserAttested: true,
      provenance: "USER_SUPPLIED_PROMETHEUS_RANGE_RESPONSE" });
    expect(exported).not.toContain("removed-fixture-label");

    fill(infrastructure, /Window P95 latency limit/, "500");
    fireEvent.click(infrastructure.getByRole("button", { name: /Capture infrastructure/ }));
    expect(scopedRegion("Engineering review decision").getByRole("button", {
      name: /Remove infrastructure observations snapshot/,
    })).toBeTruthy();
    fill(infrastructure, /Resource measurement/, "memory");
    expect(infrastructure.queryByRole("button", { name: /Export infrastructure observation/ })).toBeNull();
    upload(infrastructure, /Prometheus range response/, "{");
    await infrastructure.findByText(/Unable to read the resource report as JSON/);
    fireEvent.click(timeline.getByRole("button", { name: "Clear recording" }));
    expect(timeline.queryByRole("region", { name: "Infrastructure evidence review" })).toBeNull();
  });
});
