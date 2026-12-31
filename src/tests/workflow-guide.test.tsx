// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it } from "vitest";
import { WorkflowGuide, type Workflow } from "@/components/layout/WorkflowGuide";

afterEach(cleanup);

const journeys: [Workflow, RegExp, string][] = [
  ["overview", /risk unknown/, "/dashboard/review"],
  ["targets", /unassessed/, "/dashboard/code-analysis"],
  ["scans", /Live network scans are paused/, "/dashboard/vulnerabilities"],
  ["vulnerabilities", /still needs verification/, "/dashboard/reports"],
  ["code-analysis", /only the submitted code/, "/dashboard/supply-chain"],
  ["supply-chain", /Unresolved ranges/, "/dashboard/vulnerabilities"],
  ["compliance", /cannot certify compliance/, "/dashboard/reports"],
  ["reports", /downloaded scope/, "/dashboard/targets"],
  ["stress-test", /wrong amount/, "/docs/performance-evidence"],
  ["settings", /cannot confirm delivery/, "/dashboard/api-docs"],
  ["api-docs", /placeholders/, "/dashboard/settings"],
];

it.each(journeys)("explains the evidence boundary and next action on %s", (workflow, check, destination) => {
  const { container } = render(<WorkflowGuide workflow={workflow} />);
  const details = container.querySelector("details")!;
  expect(details.open).toBe(false);
  fireEvent.click(details.querySelector("summary")!);
  expect(details.open).toBe(true);
  expect(screen.getByText(check)).toBeTruthy();
  expect(screen.getByRole("link").getAttribute("href")).toBe(destination);
});
