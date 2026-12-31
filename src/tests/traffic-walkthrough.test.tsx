// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it } from "vitest";
import { TrafficWalkthrough } from "@/components/stress/TrafficWalkthrough";

afterEach(cleanup);

it("distinguishes a wrong checkout total from a traffic shortfall", () => {
  render(<TrafficWalkthrough />);
  expect(screen.getByText("Sample misses the goal")).toBeTruthy();
  expect(screen.getByText(/discount was lost/)).toBeTruthy();
  fireEvent.change(screen.getByLabelText(/Checkout version/), { target: { value: "fixed" } });
  expect(screen.getByText("Sample meets the goal")).toBeTruthy();
  fireEvent.change(screen.getByLabelText(/Shoppers per minute/), { target: { value: "900" } });
  expect(screen.getByText(/falls short by 30/)).toBeTruthy();
  expect(screen.queryByText(/discount was lost/)).toBeNull();
  fireEvent.change(screen.getByLabelText(/Shoppers per minute/), { target: { value: "300" } });
  expect(screen.getByText(/30 requests per second/)).toBeTruthy();
  expect(screen.getByText("Sample meets the goal")).toBeTruthy();
});
