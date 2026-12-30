// @vitest-environment jsdom

import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { TargetControlChallenge } from "@/components/targets/TargetControlChallenge";
import { stubWorkspaceFetch } from "./fixtures/workspace-screen";

const endpoint = "/api/targets/control";
const pending = {
  status: "PENDING", executionAuthorization: "NOT_GRANTED", verificationAvailable: true,
  recordName: "_review.catalog.example.test", recordValue: "local-fixture", expiresAt: "2026-12-31T00:00:00Z",
};
const button = (name: string) => screen.getByRole<HTMLButtonElement>("button", { name });

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it("publishes only refreshed record data after issuing a challenge", async () => {
  const api = stubWorkspaceFetch((url, init) => {
    if (url.pathname !== endpoint || url.searchParams.get("targetId") !== "catalog") return;
    if (init.method === "POST" && url.searchParams.get("action") === "issue") {
      return Response.json({ ...pending, recordValue: "write-response-only" }, { status: 201 });
    }
    if (!init.method) return Response.json(pending);
  });
  render(<TargetControlChallenge targetId="catalog" />);
  expect(button("Check DNS record").disabled).toBe(true);
  fireEvent.click(button("Issue / replace challenge"));
  expect(await screen.findByText(pending.recordValue)).toBeTruthy();
  expect(screen.queryByText("write-response-only")).toBeNull();
  expect(screen.getByText("Execution permission: not granted.")).toBeTruthy();
  expect(button("Check DNS record").disabled).toBe(false);
  expect(api.writes()).toHaveLength(1);
  api.assertExpectedRequests();
});

it("keeps a confirmed write visible when the refresh fails and offers a read retry", async () => {
  let readFails = true;
  const api = stubWorkspaceFetch((url, init) => {
    if (url.pathname !== endpoint) return;
    if (init.method === "POST") return Response.json({ status: "REVOKED", executionAuthorization: "NOT_GRANTED" });
    return readFails ? new Response(null, { status: 503 }) : Response.json({ status: "REVOKED", executionAuthorization: "NOT_GRANTED" });
  });
  render(<TargetControlChallenge targetId="catalog" />);
  fireEvent.click(button("Issue / replace challenge"));
  await screen.findByRole("alert");
  expect(screen.getByText("Operation accepted. Refresh to load the current server record.")).toBeTruthy();
  expect(button("Check DNS record").disabled).toBe(true);
  readFails = false;
  fireEvent.click(button("Refresh record"));
  expect(await screen.findByText(/^Revoked$/)).toBeTruthy();
  expect(button("Revoke record").disabled).toBe(true);
  expect(api.writes()).toHaveLength(1);
  api.assertExpectedRequests();
});

it("does not show the old target's record after a target switch", async () => {
  const response = Promise.withResolvers<Response>();
  const stale = Response.json(pending);
  const decode = vi.spyOn(stale, "json");
  const api = stubWorkspaceFetch(url => {
    if (url.pathname !== endpoint) return;
    if (url.searchParams.get("targetId") === "catalog") return response.promise;
    return Response.json({ status: "NOT_ISSUED", executionAuthorization: "NOT_GRANTED" });
  });
  const view = render(<TargetControlChallenge targetId="catalog" />);
  fireEvent.click(button("Refresh record"));
  const signal = api.fetch.mock.calls[0][1]?.signal;
  view.rerender(<TargetControlChallenge targetId="billing" />);
  expect(button("Refresh record").disabled).toBe(false);
  fireEvent.click(button("Refresh record"));
  await screen.findByText(/No challenge issued/);
  await act(() => response.resolve(stale));
  expect(signal?.aborted).toBe(true);
  expect(decode).not.toHaveBeenCalled();
  expect(screen.queryByText(pending.recordValue)).toBeNull();
  api.assertExpectedRequests();
});

it("rejects an incomplete read and does not enable record actions", async () => {
  const api = stubWorkspaceFetch(url => url.pathname === endpoint ? Response.json({ status: "PENDING" }) : undefined);
  render(<TargetControlChallenge targetId="catalog" />);
  fireEvent.click(button("Refresh record"));
  expect((await screen.findByRole("alert")).textContent).toContain("The server returned an invalid control record.");
  expect(button("Check DNS record").disabled).toBe(true);
  expect(button("Revoke record").disabled).toBe(true);
  expect(api.writes()).toEqual([]);
  api.assertExpectedRequests();
});

it("preserves a refused write without reading or retrying it automatically", async () => {
  const api = stubWorkspaceFetch((url, init) => {
    if (url.pathname === endpoint && init.method === "POST") {
      return Response.json({ error: "The fixture request was refused." }, { status: 409 });
    }
  });
  render(<TargetControlChallenge targetId="catalog" />);
  fireEvent.click(button("Issue / replace challenge"));
  expect((await screen.findByRole("alert")).textContent).toContain("The fixture request was refused.");
  expect(button("Issue / replace challenge").disabled).toBe(false);
  expect(api.fetch).toHaveBeenCalledOnce();
  api.assertExpectedRequests();
});
