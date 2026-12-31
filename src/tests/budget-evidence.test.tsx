// @vitest-environment jsdom
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, it } from "vitest";
import { calculateErrorBudgetBurn, calculateAutoscalingCooldown } from "@/lib/stress/sreBudgetEngine";
import { ErrorBudgetCard } from "@/components/stress/ErrorBudgetCard";
import { AutoscalingCooldownCard } from "@/components/stress/AutoscalingCooldownCard";

afterEach(cleanup);
it.each([
  [2, "HEALTHY", "LOW"], [15, "ELEVATED", "MODERATE"],
  [144, "CRITICAL", "SEVERE"], [200, "EXHAUSTED", "CATASTROPHIC"],
] as const)("shows the estimate from %s errors without claiming a financial audit", (errors, severity, risk) => {
  const budget = calculateErrorBudgetBurn(99.9, 10000, errors);
  render(<ErrorBudgetCard errorBudget={budget} />);
  expect(screen.getByText(severity + " (" + budget.burnRateMultiplier + "x)")).toBeTruthy();
  expect(screen.getByText(risk + " RISK")).toBeTruthy();
  expect(screen.getByText(budget.timeToBudgetExhaustion)).toBeTruthy();
  expect(screen.queryByText(/penalty exposure|real-time consumption/i)).toBeNull();
});
it("projects a full 30-day budget at twenty times the allowed error rate", () => {
  expect(calculateErrorBudgetBurn(99, 10000, 2000).timeToBudgetExhaustion).toMatch(/^2160 minutes/);
  expect(calculateErrorBudgetBurn(99, 100, 1).timeToBudgetExhaustion).toBe("30 days");
  expect(calculateErrorBudgetBurn(99.999, 50000, 1).burnRateMultiplier).toBe(2);
});
it.each([[99, 0, 0], [99, 2, 3], [99, 30, -1], [100, 100, 0], [NaN, 10, 1], [99, 3.4, 1]])(
  "does not grade impossible evidence %s / %s / %s", (goal, total, errors) => {
    expect(() => calculateErrorBudgetBurn(goal, total, errors)).toThrow(RangeError);
  },
);
it.each([[100, "IMMEDIATE"], [120, "ACCEPTABLE"], [180, "DEGRADED"], [320, "RESOURCE_LEAK_SUSPECTED"]] as const)(
  "shows a recovery estimate at %s ms without claiming direct socket measurements", (latency, status) => {
    const metrics = calculateAutoscalingCooldown(Array.from({ length: 20 }, (_, i) => ({
      second: i + 1, rps: i === 10 ? 300 : 30, p95Latency: i < 10 ? 100 : latency,
    })));
    render(<AutoscalingCooldownCard metrics={metrics} />);
    expect(screen.getByText(status)).toBeTruthy();
    expect(screen.getByText(latency === 320 ? "CHECK RESOURCE USAGE" : "NO LEAK SIGNAL")).toBeTruthy();
    expect(screen.queryByText(/all TCP sockets reclaimed|zero leaks|leak detected/i)).toBeNull();
  },
);

it("grades unrounded burn around the monthly budget", () => {
  expect(calculateErrorBudgetBurn(99, 10000, 104)).toMatchObject({
    burnRateMultiplier: 1, burnSeverity: "ELEVATED", sloComplianceStatus: "AT_RISK",
    timeToBudgetExhaustion: "28.85 days",
  });
  expect(calculateErrorBudgetBurn(99, 10000, 96).timeToBudgetExhaustion).toContain("> 30");
  expect(calculateErrorBudgetBurn(99.9, 10000, 10).timeToBudgetExhaustion).toBe("30 days");
});
