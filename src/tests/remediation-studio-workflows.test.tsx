// @vitest-environment jsdom

import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { RemediationStudioModal } from "@/components/remediation/RemediationStudioModal";
import { useCurrentUser } from "@/hooks/useCurrentUser";
import type { VulnerabilityDto } from "@/types";
import { captureWorkspaceDownload, stubWorkspaceFetch, workspaceSession as session } from "./fixtures/workspace-screen";

vi.mock("@/hooks/useCurrentUser", () => ({ useCurrentUser: vi.fn() }));

const finding: VulnerabilityDto = {
  id: "finding-1", targetId: "workspace-service", title: "Missing response security headers",
  affectedUrl: "https://catalog.example.test", httpMethod: "GET", cvssScore: 2.1,
  severity: "LOW", description: "A recorded review of response header settings.",
  status: "OPEN", detectedAt: "2026-12-01T00:00:00Z",
};
const otherFinding = { ...finding, id: "finding-2", title: "Input validation review" };
const noop = () => undefined;

function studio(vulnerability = finding, isOpen = true) {
  return <RemediationStudioModal vulnerability={vulnerability} isOpen={isOpen} onClose={noop} />;
}

function fillPreview() {
  const review = "// Reviewed fixture\nexport const enabled = true;\n";
  fireEvent.change(screen.getByLabelText("Target Repository (owner/repo)"), { target: { value: "catalog/fixture" } });
  fireEvent.change(screen.getByLabelText("Repository File Path"), { target: { value: "src/settings.ts" } });
  fireEvent.change(screen.getByLabelText("Complete replacement file content"), { target: { value: review } });
  return review;
}

function preview() {
  return screen.getByRole<HTMLButtonElement>("button", { name: "Preview Pull Request" });
}

function wafTab() {
  return screen.getByRole("tab", { name: "Virtual Patch (WAF)" });
}

let network: ReturnType<typeof stubWorkspaceFetch> | undefined;

function requests(handler: Parameters<typeof stubWorkspaceFetch>[0]) {
  network = stubWorkspaceFetch(handler);
  return network;
}

beforeEach(() => {
  vi.mocked(useCurrentUser).mockReturnValue(session);
  network = undefined;
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  network?.assertExpectedRequests();
});

it("previews the exact reviewed file without sending credentials and displays the returned plan", async () => {
  const api = requests((url, init) => {
    if (url.pathname === "/api/remediation/github-pr" && init.method === "POST") {
      return Response.json({ success: true, mode: "DRY_RUN", branchName: "review/fixture", instructions: "Review the tests locally." });
    }
  });
  render(studio());
  const review = fillPreview();
  expect(screen.queryByLabelText("GitHub credential")).toBeNull();
  fireEvent.click(preview());
  const status = await screen.findByRole("status");
  expect(status.textContent).toContain("Pull request plan prepared.");
  expect(status.textContent).toContain("review/fixture");
  expect(screen.queryByRole("link", { name: "View on GitHub" })).toBeNull();
  const [request] = api.writes();
  expect(request.body).toMatchObject({ repo: "catalog/fixture", filePath: "src/settings.ts", remediatedContent: review, dryRun: true });
  expect(request.body).not.toHaveProperty("githubToken");
  expect(request.body).not.toHaveProperty("expectedBaseSha");
  expect(request.body).not.toHaveProperty("expectedFileSha");
});

it("reports an unconfirmed preview without losing the draft, then accepts a new preview", async () => {
  let confirmed = false;
  const api = requests((url, init) => {
    if (url.pathname === "/api/remediation/github-pr" && init.method === "POST") {
      return confirmed ? Response.json({ success: true, mode: "DRY_RUN" }) : new Response(null, { status: 502 });
    }
  });
  render(studio());
  const review = fillPreview();
  fireEvent.click(preview());
  expect((await screen.findByRole("alert")).textContent).toContain("No confirmed response.");
  expect(screen.getByLabelText<HTMLTextAreaElement>("Complete replacement file content").value).toBe(review);
  confirmed = true;
  fireEvent.click(preview());
  expect((await screen.findByRole("status")).textContent).toContain("Pull request plan prepared.");
  expect(api.writes()).toHaveLength(2);
});

it("keeps the reviewed example readable for auditors without submitting repository or rule requests", async () => {
  vi.mocked(useCurrentUser).mockReturnValue({ ...session, role: "AUDITOR" });
  const api = requests(() => undefined);
  const writeText = vi.fn().mockResolvedValue(undefined);
  vi.stubGlobal("navigator", { clipboard: { writeText } });
  const { container } = render(studio());
  expect(preview().disabled).toBe(true);
  const example = Array.from(container.querySelectorAll("pre"), line => line.textContent).join("\n");
  expect(example).toContain("Strict-Transport-Security");
  fireEvent.click(screen.getByRole("button", { name: "Copy Example" }));
  await screen.findByRole("button", { name: "Example Copied" });
  expect(writeText).toHaveBeenCalledWith(example);
  fireEvent.click(wafTab());
  expect(screen.getByText(/generation requires OPERATOR or ADMIN role/)).toBeTruthy();
  expect(api.writes()).toEqual([]);
});

it("ignores a previous finding's pending rule response and exports only the newly selected finding's fixture", async () => {
  const pending = Promise.withResolvers<Response>();
  const bundle = { ruleCategory: "Fixture policy review", ruleId: 42, nginx: "# Nginx fixture", modsecurity: "# ModSecurity fixture", cloudflare: "# Cloudflare fixture" };
  const api = requests((url, init) => {
    if (url.pathname !== "/api/remediation/waf" || init.method !== "POST") return;
    const { vulnerability } = JSON.parse(String(init.body));
    return vulnerability.id === finding.id ? pending.promise : Response.json({ bundle });
  });
  const { create, filenames, revoke } = captureWorkspaceDownload();
  const view = render(studio());
  fireEvent.click(wafTab());
  expect(screen.getByText(/Synthesizing perimeter/)).toBeTruthy();
  view.rerender(studio(otherFinding));
  fireEvent.click(wafTab());
  expect(await screen.findByText(bundle.nginx)).toBeTruthy();
  await act(async () => pending.resolve(Response.json({ bundle: { ...bundle, nginx: "# Late old fixture" } })));
  expect(screen.queryByText("# Late old fixture")).toBeNull();
  fireEvent.click(screen.getByRole("tab", { name: "Cloudflare WAF" }));
  expect(screen.getByText(bundle.cloudflare)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Download" }));
  expect(filenames).toEqual(["veydris-cloudflare-rule-42.txt"]);
  expect(await create.mock.calls[0][0].text()).toBe(bundle.cloudflare);
  expect(revoke).toHaveBeenCalledWith("blob:fixture-export");
  expect(api.writes().map(({ body }) => body.vulnerability.id)).toEqual([finding.id, otherFinding.id]);
});

it("releases a pending preview when the finding changes without overwriting the next preview", async () => {
  const pending = Promise.withResolvers<Response>();
  let count = 0;
  requests((url, init) => {
    if (url.pathname === "/api/remediation/github-pr" && init.method === "POST") {
      count += 1;
      return count === 1 ? pending.promise : Response.json({ success: true, mode: "DRY_RUN", branchName: "review/new" });
    }
  });
  const view = render(studio());
  fillPreview();
  fireEvent.click(preview());
  expect(preview().disabled).toBe(true);
  view.rerender(studio(otherFinding));
  expect(screen.getByLabelText<HTMLTextAreaElement>("Complete replacement file content").value).toBe("");
  expect(preview().disabled).toBe(false);
  fillPreview();
  fireEvent.click(preview());
  await waitFor(() => expect(screen.getByRole("status").textContent).toContain("review/new"));
  await act(async () => pending.resolve(Response.json({ success: false, error: "Late previous preview." })));
  expect(screen.queryByText("Late previous preview.")).toBeNull();
  expect(screen.getByRole("status").textContent).toContain("review/new");
});

it("keeps rule actions unavailable after a failed request and offers a fresh review on retry", async () => {
  const bundle = { ruleCategory: "Fixture policy", ruleId: 51, nginx: "# Reviewed Nginx fixture", modsecurity: "# ModSecurity fixture", cloudflare: "# Cloudflare fixture" };
  let available = false;
  const api = requests((url, init) => {
    if (url.pathname === "/api/remediation/waf" && init.method === "POST") {
      return available ? Response.json({ bundle }) : Response.json({ error: "Rule service unavailable." }, { status: 503 });
    }
  });
  render(studio());
  fireEvent.click(wafTab());
  expect(await screen.findByText("Rule service unavailable.")).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Download" })).toBeNull();
  available = true;
  fireEvent.click(screen.getByRole("tab", { name: "Code Patch & PR" }));
  fireEvent.click(wafTab());
  expect(await screen.findByText(bundle.nginx)).toBeTruthy();
  expect(screen.getByRole("button", { name: "Download" })).toBeTruthy();
  expect(api.writes()).toHaveLength(2);
});

it("keeps clipboard confirmation attached to the platform whose rule was copied", async () => {
  const pending = Promise.withResolvers<void>();
  const writeText = vi.fn().mockReturnValueOnce(pending.promise).mockResolvedValueOnce(undefined);
  vi.stubGlobal("navigator", { clipboard: { writeText } });
  const bundle = {
    ruleCategory: "Fixture policy", ruleId: 42,
    nginx: "# Nginx fixture", modsecurity: "# ModSecurity fixture", cloudflare: "# Cloudflare fixture",
  };
  requests((url) => {
    if (url.pathname === "/api/remediation/waf") return Response.json({ bundle });
  });
  render(studio());
  fireEvent.click(wafTab());
  fireEvent.click(await screen.findByRole("button", { name: "Copy Rule" }));
  fireEvent.click(screen.getByRole("tab", { name: "Cloudflare WAF" }));
  await act(() => pending.resolve());
  expect(screen.getByText(bundle.cloudflare)).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Copied" })).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Copy Rule" }));
  await screen.findByRole("button", { name: "Copied" });
  expect(writeText.mock.calls).toEqual([[bundle.nginx], [bundle.cloudflare]]);
});
