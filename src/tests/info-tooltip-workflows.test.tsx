// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { InfoTooltip } from "@/components/ui/InfoTooltip";

afterEach(cleanup);

it("associates the visible information dialog and restores trigger focus on Escape", () => {
  render(<InfoTooltip term="Recorded evidence" description="Review the original record." whyItMatters="Scope may change." />);
  const trigger = screen.getByRole("button", { name: "What is Recorded evidence?" });
  fireEvent.click(trigger);
  const panel = screen.getByRole("dialog", { name: "Recorded evidence" });
  expect(trigger.getAttribute("aria-controls")).toBe(panel.id);
  expect(trigger.getAttribute("aria-expanded")).toBe("true");
  const close = within(panel).getByRole("button", { name: "Close Recorded evidence info" });
  close.focus();
  fireEvent.keyDown(close, { key: "Escape" });
  expect(document.activeElement).toBe(trigger);
  expect(trigger.getAttribute("aria-expanded")).toBe("false");
  expect(screen.queryByRole("dialog")).toBeNull();
});

it("keeps inside interaction local and dismisses on outside pointer input", () => {
  const onParentClick = vi.fn();
  render(<><div onClick={onParentClick}><InfoTooltip term="Fixture" description="Stored evidence." /></div><button type="button">Outside</button></>);
  fireEvent.click(screen.getByRole("button", { name: "What is Fixture?" }));
  const dialog = screen.getByRole("dialog");
  fireEvent.mouseDown(dialog);
  fireEvent.click(dialog);
  expect(onParentClick).not.toHaveBeenCalled();
  expect(screen.getByText("Stored evidence.")).toBeTruthy();
  fireEvent.mouseDown(screen.getByRole("button", { name: "Outside" }));
  expect(screen.queryByRole("dialog")).toBeNull();
});

it("dismisses when keyboard focus leaves the control", () => {
  render(<><InfoTooltip term="Fixture" description="Stored evidence." /><button type="button">Next control</button></>);
  const trigger = screen.getByRole("button", { name: "What is Fixture?" });
  const next = screen.getByRole("button", { name: "Next control" });
  trigger.focus();
  fireEvent.click(trigger);
  expect(screen.getByRole("dialog")).toBeTruthy();
  fireEvent.blur(trigger, { relatedTarget: next });
  expect(screen.queryByRole("dialog")).toBeNull();
});

it("closes with its labelled button and omits a trigger when there is no description", () => {
  render(<><InfoTooltip term="Empty note" /><InfoTooltip term="Visible note" description="Fixture description." /></>);
  expect(screen.queryByRole("button", { name: "What is Empty note?" })).toBeNull();
  const trigger = screen.getByRole("button", { name: "What is Visible note?" });
  fireEvent.click(trigger);
  fireEvent.click(screen.getByRole("button", { name: "Close Visible note info" }));
  expect(document.activeElement).toBe(trigger);
  expect(screen.queryByRole("dialog")).toBeNull();
});
