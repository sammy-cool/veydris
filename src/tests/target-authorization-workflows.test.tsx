// @vitest-environment jsdom

import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { TargetAuthorizationDossier } from "@/components/targets/TargetAuthorizationDossier";
import type { TargetDto } from "@/types";
import { captureWorkspaceDownload, stubWorkspaceFetch } from "./fixtures/workspace-screen";

const workspaceId = "workspace-fixture";
const target: TargetDto = {
  id: "catalog-target", workspaceId, name: "Catalog staging", url: "https://catalog.example.test/health",
  environment: "staging", securityScore: 0, sslStatus: "Unassessed", lastScannedAt: null,
  createdAt: "2026-12-01T00:00:00Z",
};
const other = { ...target, id: "checkout-target", name: "Checkout staging", url: "https://checkout.example.test/health" };
const scope = { url: target.url, environment: target.environment };
const pendingConsent = {
  status: "PENDING_REVIEW", version: "fixture-v1", canReview: false, currentScope: scope, recordedScope: scope,
  ownerReference: "PLATFORM-TEAM", approvalReference: "SEC-123", expiresAt: "2027-01-04T00:00:00.000Z",
};

let api: ReturnType<typeof stubWorkspaceFetch> | undefined;
function requests(handler: Parameters<typeof stubWorkspaceFetch>[0] = () => undefined) {
  api = stubWorkspaceFetch(handler);
  return api;
}
function inventory(targets = [target, other]) {
  return <TargetAuthorizationDossier targets={targets} workspaceId={workspaceId} />;
}
function selectTarget(id = target.id) {
  fireEvent.change(screen.getByRole("combobox", { name: "Registered target" }), { target: { value: id } });
}
function fill(container: Pick<typeof screen, "getByLabelText">, label: string | RegExp, value: string) {
  fireEvent.change(container.getByLabelText(label), { target: { value } });
}
function consent() {
  return within(screen.getByRole("region", { name: "Server-side consent references" }));
}
function draftButton() {
  return screen.getByRole<HTMLButtonElement>("button", { name: "Export authorization draft (JSON)" });
}
function expiryIn(days: number) {
  return new Date(Date.now() + days * 86400_000).toISOString().slice(0, 10);
}

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  api?.assertExpectedRequests();
  api = undefined;
});

it("exports only the selected workspace's local authorization draft after fresh confirmation", async () => {
  vi.useFakeTimers();
  const network = requests();
  const { create, filenames, revoke } = captureWorkspaceDownload();
  render(inventory([target, { ...other, workspaceId: "foreign-workspace" }]));
  expect(screen.queryByRole("option", { name: /Checkout staging/ })).toBeNull();
  expect(screen.queryByRole("button", { name: "Export authorization draft (JSON)" })).toBeNull();
  selectTarget();
  const expiry = expiryIn(10);
  fill(screen, "Asset owner reference", "PLATFORM-TEAM");
  fill(screen, "Approval record reference", "SEC-123");
  fill(screen, /Review expiry/, expiry);
  const confirm = screen.getByRole<HTMLInputElement>("checkbox", { name: /local planning record/ });
  expect(draftButton().disabled).toBe(true);
  fireEvent.click(confirm);
  fill(screen, "Approval record reference", "SEC-124");
  expect(confirm.checked).toBe(false);
  expect(draftButton().disabled).toBe(true);
  fireEvent.click(confirm);
  fireEvent.click(draftButton());
  expect(filenames).toEqual(["veydris-target-authorization-draft.json"]);
  const draft = JSON.parse(await create.mock.calls[0][0].text());
  expect(draft).toMatchObject({
    schema: "veydris.target-authorization-draft.v1", provenance: "LOCAL_USER_SUPPLIED_DRAFT",
    ownershipStatus: "NOT_VERIFIED", executionAuthorization: "NOT_GRANTED",
    scope: { workspaceId, targetId: target.id, ...scope, targetUrl: target.url, boundary: "EXACT_REGISTERED_URL_ONLY" },
    references: { owner: "PLATFORM-TEAM", approval: "SEC-124" }, expiresAt: `${expiry}T00:00:00.000Z`,
    restrictions: { networkExecutionAllowed: false, subdomainsIncluded: false, redirectsIncluded: false },
  });
  expect(screen.getByRole("status").textContent).toContain("Draft export requested");
  await act(async () => vi.advanceTimersByTimeAsync(1000));
  expect(revoke).toHaveBeenCalledWith("blob:fixture-export");
  expect(network.fetch).not.toHaveBeenCalled();
});

it("rejects an expired draft and clears all fields when the registered URL changes", () => {
  requests();
  const { create } = captureWorkspaceDownload();
  const view = render(inventory());
  selectTarget();
  fill(screen, "Asset owner reference", "PLATFORM-TEAM");
  fill(screen, "Approval record reference", "SEC-123");
  fill(screen, /Review expiry/, expiryIn(-1));
  fireEvent.click(screen.getByRole("checkbox", { name: /local planning record/ }));
  fireEvent.click(draftButton());
  expect(screen.getByRole("alert").textContent).toContain("Expiry must be in the future");
  expect(create).not.toHaveBeenCalled();

  const updated = { ...target, url: "https://catalog.example.test/ready" };
  view.rerender(inventory([updated, other]));
  expect(screen.getByText(updated.url)).toBeTruthy();
  expect(screen.getByLabelText<HTMLInputElement>("Approval record reference").value).toBe("");
  expect(screen.queryByRole("alert")).toBeNull();
  expect(draftButton().disabled).toBe(true);
});

it("binds consent submission to the last server scope and requires a separate reviewer", async () => {
  let recorded = false;
  const network = requests((url, init) => {
    if (url.pathname !== "/api/targets/consent") return;
    if (init.method === "POST") {
      recorded = true;
      return Response.json({ status: "RECORDED", executionAuthorization: "NOT_GRANTED" });
    }
    return Response.json(recorded ? pendingConsent : { status: "NOT_RECORDED", version: null, canReview: false, currentScope: scope });
  });
  render(inventory());
  selectTarget();
  const area = consent();
  fireEvent.click(area.getByRole("button", { name: "Refresh consent record" }));
  await area.findByText("not recorded");
  fill(area, "Asset owner reference", "PLATFORM-TEAM");
  fill(area, "Approval record reference", "SEC-122");
  const expires = expiryIn(10);
  fill(area, /Expiry date/, expires);
  const confirm = area.getByRole<HTMLInputElement>("checkbox", { name: /reviewed the original consent reference/ });
  fireEvent.click(confirm);
  fill(area, "Approval record reference", "SEC-123");
  const save = area.getByRole<HTMLButtonElement>("button", { name: "Save consent references" });
  expect(save.disabled).toBe(true);
  fireEvent.click(confirm);
  fireEvent.click(save);
  await area.findByText("pending review");
  expect(area.getByText("A different administrator must review this record.")).toBeTruthy();
  expect(area.queryByRole("button", { name: "Record independent review" })).toBeNull();
  expect(area.getByText("Not granted")).toBeTruthy();
  expect(network.writes()).toEqual([{
    url: `/api/targets/consent?targetId=${target.id}`, method: "POST",
    body: { action: "submit", expectedVersion: null, expectedUrl: target.url, expectedEnvironment: target.environment,
      ownerReference: "PLATFORM-TEAM", approvalReference: "SEC-123", expiresOnUtc: expires, confirmed: true },
  }]);
});

it("requires review acknowledgement and uses refreshed record versions for review and revocation", async () => {
  let record = { ...pendingConsent, canReview: true };
  const network = requests((url, init) => {
    if (url.pathname !== "/api/targets/consent") return;
    if (init.method !== "POST") return Response.json(record);
    const action = JSON.parse(String(init.body)).action;
    record = { ...record, status: action === "review" ? "REFERENCES_REVIEWED" : "REVOKED", canReview: false, version: "fixture-v2" };
    return Response.json({ status: "RECORDED" });
  });
  render(inventory());
  selectTarget();
  const area = consent();
  fireEvent.click(area.getByRole("button", { name: "Refresh consent record" }));
  const review = await area.findByRole<HTMLButtonElement>("button", { name: "Record independent review" });
  expect(review.disabled).toBe(true);
  fireEvent.click(area.getByRole("checkbox", { name: /independently reviewed/ }));
  fireEvent.click(review);
  await area.findByText("references reviewed");
  fireEvent.click(area.getByRole("button", { name: "Revoke record" }));
  await area.findByText("revoked");
  expect(area.queryByRole("button", { name: "Revoke record" })).toBeNull();
  expect(network.writes().map(({ body }) => [body.action, body.expectedVersion, body.confirmed])).toEqual([
    ["review", "fixture-v1", true], ["revoke", "fixture-v2", false],
  ]);
});

it("clears actions after a version conflict until the administrator refreshes the record", async () => {
  const network = requests((url, init) => {
    if (url.pathname !== "/api/targets/consent") return;
    if (init.method === "POST") return Response.json({ error: "Record changed." }, { status: 409 });
    return Response.json(pendingConsent);
  });
  render(inventory());
  selectTarget();
  const area = consent();
  const refresh = area.getByRole("button", { name: "Refresh consent record" });
  fireEvent.click(refresh);
  fireEvent.click(await area.findByRole("button", { name: "Revoke record" }));
  expect((await area.findByRole("alert")).textContent).toContain("Record changed. Refresh before retrying.");
  expect(area.queryByRole("button", { name: "Revoke record" })).toBeNull();
  fireEvent.click(refresh);
  expect(await area.findByRole("button", { name: "Revoke record" })).toBeTruthy();
  expect(network.writes()).toHaveLength(1);
});

it("cancels a consent mutation on selection change and skips the old target's follow-up read", async () => {
  const pending = Promise.withResolvers<Response>();
  const network = requests((url, init) => {
    if (url.pathname !== "/api/targets/consent") return;
    if (init.method === "POST") return pending.promise;
    return Response.json(pendingConsent);
  });
  render(inventory());
  selectTarget();
  fireEvent.click(consent().getByRole("button", { name: "Refresh consent record" }));
  fireEvent.click(await consent().findByRole("button", { name: "Revoke record" }));
  expect(consent().getByRole("button", { name: "Refresh consent record" })).toHaveProperty("disabled", true);
  const signal = network.fetch.mock.calls[1][1]?.signal;
  selectTarget(other.id);
  expect(signal?.aborted).toBe(true);
  await act(async () => pending.resolve(Response.json({ status: "RECORDED" })));
  expect(network.fetch).toHaveBeenCalledTimes(2);
  expect(consent().queryByText("PLATFORM-TEAM")).toBeNull();
});

it("reports an unavailable consent read without exposing review controls and recovers on refresh", async () => {
  let available = false;
  const network = requests((url) => {
    if (url.pathname !== "/api/targets/consent") return;
    return available ? Response.json(pendingConsent) : new Response(null, { status: 503 });
  });
  render(inventory());
  selectTarget();
  const area = consent();
  const refresh = area.getByRole("button", { name: "Refresh consent record" });
  fireEvent.click(refresh);
  expect((await area.findByRole("alert")).textContent).toContain("Unable to read the consent record.");
  expect(area.queryByRole("button", { name: "Revoke record" })).toBeNull();
  available = true;
  fireEvent.click(refresh);
  expect(await area.findByText("pending review")).toBeTruthy();
  expect(area.queryByRole("alert")).toBeNull();
  expect(network.writes()).toEqual([]);
});

it("reports a declined consent mutation with a non-JSON response and asks for a fresh read", async () => {
  const network = requests((url, init) => {
    if (url.pathname !== "/api/targets/consent") return;
    if (init.method === "POST") return new Response("Unavailable", { status: 502 });
    return Response.json(pendingConsent);
  });
  render(inventory());
  selectTarget();
  const area = consent();
  fireEvent.click(area.getByRole("button", { name: "Refresh consent record" }));
  fireEvent.click(await area.findByRole("button", { name: "Revoke record" }));
  expect((await area.findByRole("alert")).textContent)
    .toContain("Consent operation was not accepted. Refresh before retrying.");
  expect(area.queryByRole("button", { name: "Revoke record" })).toBeNull();
  expect(network.fetch).toHaveBeenCalledTimes(2);
});
