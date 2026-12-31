// @vitest-environment jsdom

import { observeNavigation } from "./fixtures/observe-navigation";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import SupplyChainPage from "@/app/dashboard/supply-chain/page";
import { useCurrentUser } from "@/hooks/useCurrentUser";
import { captureWorkspaceDownload, stubWorkspaceFetch, workspaceSession as session } from "./fixtures/workspace-screen";

vi.mock("@/hooks/useCurrentUser", () => ({ useCurrentUser: vi.fn() }));
vi.mock("next/navigation", () => ({ useRouter: () => ({ push: vi.fn() }) }));

const manifest = { name: "storefront-fixture", dependencies: { "example-library": "1.0.0" } };
const versioned = {
  name: "example-library", version: "1.0.0", purl: "pkg:npm/example-library@1.0.0",
  direct: true, scope: "required",
};
const unresolved = {
  name: "pending-library", version: "^2.0.0", purl: "pkg:npm/pending-library",
  direct: false, scope: "optional", versionUnresolved: true,
};
const cyclonedx = {
  bomFormat: "CycloneDX", specVersion: "1.5", version: 1,
  components: [{ type: "library", name: versioned.name, version: versioned.version, purl: versioned.purl }],
};
const finding = {
  id: "fixture-advisory", cveId: "FIXTURE-CVE-1", packageName: versioned.name,
  installedVersion: "1.0.0", fixedVersion: "1.0.1", severity: "HIGH", cvssScore: 7.2,
  cweId: "CWE-0", title: "Fixture advisory", description: "Synthetic advisory metadata.",
  upgradeCommand: "Example update to 1.0.1", source: "Fixture",
};
const target = { id: "catalog", name: "Catalog staging" };

function report(projectName = "workspace-inventory", withFinding = false, withOsv = false) {
  return {
    projectName, projectVersion: "1.0.0", auditedAt: "2026-12-01T00:00:00Z",
    summary: {
      totalComponents: 2, vulnerableComponents: Number(withFinding), totalVulnerabilities: Number(withFinding),
      criticalCount: 0, highCount: Number(withFinding), mediumCount: 0, lowCount: 0,
      owaspA06Status: withFinding ? "WARN" : "NOT_ASSESSED", osvLiveQueried: withOsv,
    },
    osvEvidence: {
      status: withOsv ? "PARTIAL" : "NOT_REQUESTED", totalComponents: 2, queriedComponents: Number(withOsv),
      references: withOsv ? [{ packageName: versioned.name, version: versioned.version, advisoryId: "OSV-FIXTURE-1" }] : [],
    },
    components: [versioned, unresolved],
    vulnerabilities: withFinding ? [finding] : [],
    cyclonedxSbom: cyclonedx,
  };
}

let network: ReturnType<typeof stubWorkspaceFetch> | undefined;
function requests(handler?: Parameters<typeof stubWorkspaceFetch>[0]) {
  network = stubWorkspaceFetch((url, init) => {
    const response = handler?.(url, init);
    if (response) return response;
    if (url.pathname === "/api/targets") return Response.json([target]);
    if (url.pathname === "/api/supply-chain" && !init.method) return Response.json(report());
  });
  return network;
}
function button(name: string) {
  return screen.getByRole<HTMLButtonElement>("button", { name });
}
function setNpmDraft(value: string) {
  fireEvent.change(screen.getByRole("textbox", { name: "Custom package.json manifest" }), { target: { value } });
}
async function inventoryReady() {
  await screen.findByText("workspace-inventory@1.0.0");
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

describe("Supply Chain workspace review", () => {
  it("waits for verified workspace context before making inventory requests", () => {
    const api = requests();
    vi.mocked(useCurrentUser).mockReturnValue({ ...session, loaded: false });
    const view = render(<SupplyChainPage />);
    expect(screen.getByRole("status").textContent).toContain("Loading workspace supply chain");
    vi.mocked(useCurrentUser).mockReturnValue({ ...session, workspaceId: undefined });
    view.rerender(<SupplyChainPage />);
    expect(screen.getByRole("alert").textContent).toContain("Workspace context unavailable");
    expect(api.fetch).not.toHaveBeenCalled();
  });

  it("recovers from a failed inventory load and enables export after a successful retry", async () => {
    let available = false;
    requests((url) => {
      if (url.pathname === "/api/supply-chain" && !available) {
        return Response.json({ error: "Inventory temporarily unavailable." }, { status: 503 });
      }
    });
    render(<SupplyChainPage />);
    expect((await screen.findByRole("alert")).textContent).toBe("Inventory temporarily unavailable.");
    const exportInventory = button("Export versioned components (CycloneDX)");
    expect(exportInventory.disabled).toBe(true);
    expect(screen.queryByText("No offline advisory matches")).toBeNull();

    available = true;
    fireEvent.click(button("Audit Current Workspace"));
    await inventoryReady();
    expect(screen.queryByRole("alert")).toBeNull();
    expect(exportInventory.disabled).toBe(false);
    expect(screen.getByText("No offline advisory matches")).toBeTruthy();
  });

  it("lets auditors filter component input and download the versioned CycloneDX inventory", async () => {
    vi.mocked(useCurrentUser).mockReturnValue({ ...session, role: "AUDITOR" });
    const api = requests();
    const { create, revoke, filenames } = captureWorkspaceDownload();
    render(<SupplyChainPage />);
    await inventoryReady();
    expect(button("Run Manifest Audit").disabled).toBe(true);
    expect(screen.getByRole<HTMLInputElement>("checkbox", { name: /OSV.dev/ }).disabled).toBe(true);
    fireEvent.click(button("Input components (2)"));
    expect(screen.getByText("pending-library")).toBeTruthy();
    expect(screen.getByText("Unresolved version")).toBeTruthy();
    expect(screen.getByText("Not exported")).toBeTruthy();
    fireEvent.change(screen.getByRole("textbox", { name: "Filter SBOM packages or PURL" }), {
      target: { value: "PKG:NPM/EXAMPLE-LIBRARY" },
    });
    expect(screen.queryByText("pending-library")).toBeNull();
    expect(screen.getByText("example-library")).toBeTruthy();
    expect(screen.getByText("1 unresolved versions excluded from export")).toBeTruthy();

    fireEvent.click(button("Export versioned components (CycloneDX)"));
    expect(filenames).toEqual(["workspace-inventory-sbom.cdx.json"]);
    const [blob] = create.mock.calls[0];
    expect(blob.type).toBe("application/vnd.cyclonedx+json;charset=utf-8");
    expect(JSON.parse(await blob.text())).toEqual(cyclonedx);
    expect(revoke).toHaveBeenCalledWith("blob:fixture-export");
    expect(api.writes()).toEqual([]);
  });

  it.each([
    ["{", "Invalid package.json syntax: please provide valid JSON."],
    ["[]", "Invalid package.json format: expected a JSON object."],
  ])("validates npm input %s without submitting it", async (input, message) => {
    const api = requests();
    render(<SupplyChainPage />);
    await inventoryReady();
    setNpmDraft(input);
    fireEvent.click(button("Run Manifest Audit"));
    expect(screen.getByRole("alert").textContent).toBe(message);
    expect(api.writes()).toEqual([]);
    expect(button("Run Manifest Audit").disabled).toBe(false);
  });

  it("submits raw Python and Go manifests and preserves an edited draft on ecosystem change", async () => {
    const api = requests((url, init) => {
      if (url.pathname === "/api/supply-chain" && init.method === "POST") return Response.json(report("custom-inventory"));
    });
    render(<SupplyChainPage />);
    await inventoryReady();
    const ecosystem = screen.getByRole("combobox", { name: "Select dependency ecosystem" });
    fireEvent.change(ecosystem, { target: { value: "pypi" } });
    const pythonDraft = "example-library==1.0.0\n";
    const python = screen.getByRole<HTMLTextAreaElement>("textbox", { name: "Custom requirements.txt manifest" });
    expect(python.value).toBe("");
    expect(button("Run Manifest Audit").disabled).toBe(true);
    fireEvent.change(python, { target: { value: "  " } });
    expect(button("Run Manifest Audit").disabled).toBe(true);
    fireEvent.click(button("Load sample manifest"));
    expect(python.value).toContain("==");
    fireEvent.change(python, { target: { value: pythonDraft } });
    fireEvent.click(button("Run Manifest Audit"));
    await screen.findByText("custom-inventory@1.0.0");

    fireEvent.change(ecosystem, { target: { value: "go" } });
    const go = screen.getByRole<HTMLTextAreaElement>("textbox", { name: "Custom go.mod manifest" });
    expect(go.value).toBe(pythonDraft);
    const goDraft = "module example.test/storefront\n\ngo 1.24\n";
    fireEvent.change(go, { target: { value: goDraft } });
    fireEvent.click(button("Run Manifest Audit"));
    await waitFor(() => expect(button("Run Manifest Audit").disabled).toBe(false));
    expect(api.writes().map(({ body }) => body)).toEqual([
      { ecosystem: "pypi", rawManifestText: pythonDraft, liveOsvLookup: false },
      { ecosystem: "go", rawManifestText: goDraft, liveOsvLookup: false },
    ]);
  });

  it("requires OSV opt-in and keeps partial references separate from reviewed backlog writes", async () => {
    const api = requests((url, init) => {
      if (url.pathname !== "/api/supply-chain" || init.method !== "POST") return;
      const payload = JSON.parse(String(init.body));
      if (payload.promoteToBacklog) return Response.json({ promotion: { promotedCount: 1, skippedCount: 0 } });
      return Response.json(report(manifest.name, true, payload.liveOsvLookup));
    });
    render(<SupplyChainPage />);
    await inventoryReady();
    setNpmDraft(JSON.stringify(manifest));
    const osv = screen.getByRole<HTMLInputElement>("checkbox", { name: /OSV.dev/ });
    expect(osv.checked).toBe(false);
    fireEvent.click(button("Run Manifest Audit"));
    await screen.findByText("Fixture advisory");
    expect(screen.queryByText("OSV-FIXTURE-1")).toBeNull();

    fireEvent.click(osv);
    fireEvent.click(button("Run Manifest Audit"));
    await screen.findByText("OSV-FIXTURE-1");
    expect(screen.getByRole("status").textContent).toContain("PARTIAL: 1 of 2");
    const promote = button("Record reviewed manifest matches");
    expect(promote.disabled).toBe(true);
    fireEvent.change(screen.getByRole("combobox", { name: "Select target for backlog promotion" }), {
      target: { value: target.id },
    });
    fireEvent.click(promote);
    expect(await screen.findByText(/Recorded 1 offline advisory matches .*Deployment provenance remains unverified/)).toBeTruthy();
    expect(api.writes().map(({ body }) => body)).toEqual([
      { ecosystem: "npm", manifestJson: manifest, liveOsvLookup: false },
      { ecosystem: "npm", manifestJson: manifest, liveOsvLookup: true },
      { ecosystem: "npm", manifestJson: manifest, liveOsvLookup: false, targetId: target.id, promoteToBacklog: true },
    ]);

    setNpmDraft(JSON.stringify({ ...manifest, name: "unreviewed-draft" }));
    expect(screen.queryByRole("button", { name: "Record reviewed manifest matches" })).toBeNull();
  });

  it("keeps workspace inventory and sample results ineligible for backlog writes", async () => {
    const api = requests((url, init) => {
      if (url.pathname === "/api/supply-chain") {
        return Response.json({ ...report(init.method === "POST" ? "sample-review" : "workspace-inventory", true), previewOnly: init.method === "POST" });
      }
    });
    render(<SupplyChainPage />);
    await inventoryReady();
    expect(screen.getByText("Fixture advisory")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Record reviewed manifest matches" })).toBeNull();
    fireEvent.click(button("Load sample manifest"));
    fireEvent.click(button("Run Manifest Audit"));
    await screen.findByText("sample-review@1.0.0");
    expect(screen.getByText(/Practice manifest. No live lookup/)).toBeTruthy();
    expect(screen.getByRole<HTMLButtonElement>("button", { name: /Export versioned components/ }).disabled).toBe(true);
    expect(screen.queryByRole("button", { name: "Record reviewed manifest matches" })).toBeNull();
    expect(api.writes()).toHaveLength(1);
  });

  it("keeps the reviewed draft available after a failed backlog write and retries for the same target", async () => {
    let available = false;
    const api = requests((url, init) => {
      if (url.pathname !== "/api/supply-chain" || init.method !== "POST") return;
      if (!JSON.parse(String(init.body)).promoteToBacklog) return Response.json(report(manifest.name, true));
      return available
        ? Response.json({ promotion: { promotedCount: 0, skippedCount: 1 } })
        : Response.json({ error: "Backlog unavailable." }, { status: 503 });
    });
    render(<SupplyChainPage />);
    await inventoryReady();
    setNpmDraft(JSON.stringify(manifest));
    fireEvent.click(button("Run Manifest Audit"));
    const destination = await screen.findByRole<HTMLSelectElement>("combobox", { name: "Select target for backlog promotion" });
    fireEvent.change(destination, { target: { value: target.id } });
    fireEvent.click(button("Record reviewed manifest matches"));
    expect((await screen.findByRole("alert")).textContent).toBe("Backlog unavailable.");
    expect(screen.queryByText(/already tracked/)).toBeNull();
    expect(destination.value).toBe(target.id);

    available = true;
    fireEvent.click(button("Record reviewed manifest matches"));
    await screen.findByText(/Recorded 0 offline advisory matches .*1 already tracked/);
    expect(screen.queryByRole("alert")).toBeNull();
    expect(api.writes()).toHaveLength(3);
    expect(api.writes()[2]).toEqual(api.writes()[1]);
  });

  it("retains a rejected draft and requires a registered target after review succeeds", async () => {
    let available = false;
    const api = requests((url, init) => {
      if (url.pathname === "/api/targets") return Response.json([]);
      if (url.pathname === "/api/supply-chain" && init.method === "POST") {
        return available ? Response.json(report(manifest.name, true)) : new Response(null, { status: 422 });
      }
    });
    render(<SupplyChainPage />);
    await inventoryReady();
    setNpmDraft(JSON.stringify(manifest));
    fireEvent.click(button("Run Manifest Audit"));
    expect((await screen.findByRole("alert")).textContent).toBe("Custom manifest audit failed");
    expect(screen.getByDisplayValue(JSON.stringify(manifest))).toBeTruthy();
    expect(screen.getByText("workspace-inventory@1.0.0")).toBeTruthy();

    available = true;
    fireEvent.click(button("Run Manifest Audit"));
    await screen.findByText("Register a target before recording reviewed manifest matches.");
    expect(screen.queryByRole("button", { name: "Record reviewed manifest matches" })).toBeNull();
    expect(api.writes()).toHaveLength(2);
  });

  it("clears previous inventory and aborts a pending review when the workspace changes", async () => {
    const pending = Promise.withResolvers<Response>();
    let workspace = "workspace-inventory";
    const api = requests((url, init) => {
      if (url.pathname === "/api/supply-chain") {
        return init.method === "POST" ? pending.promise : Response.json(report(workspace));
      }
    });
    const view = render(<SupplyChainPage />);
    await inventoryReady();
    setNpmDraft(JSON.stringify(manifest));
    fireEvent.click(button("Run Manifest Audit"));
    const review = api.fetch.mock.calls.find(([, init]) => init?.method === "POST")?.[1];

    workspace = "second-workspace";
    vi.mocked(useCurrentUser).mockReturnValue({ ...session, workspaceId: "workspace-b" });
    view.rerender(<SupplyChainPage />);
    expect(screen.queryByText("workspace-inventory@1.0.0")).toBeNull();
    expect(button("Export versioned components (CycloneDX)").disabled).toBe(true);
    await screen.findByText("second-workspace@1.0.0");
    await act(async () => pending.resolve(Response.json(report("old-review", true))));
    expect(review?.signal?.aborted).toBe(true);
    expect(screen.queryByText("old-review@1.0.0")).toBeNull();
    expect(screen.queryByDisplayValue(JSON.stringify(manifest))).toBeNull();
  });
});

it("redirects expired inventory reads without an automatic manifest submission", async () => {
  const assign = observeNavigation();
  const api = requests(url => url.pathname === "/api/supply-chain" ? new Response(null, { status: 401 }) : undefined);
  render(<SupplyChainPage />);
  await waitFor(() => expect(assign).toHaveBeenCalledWith("/login"));
  expect(api.writes()).toEqual([]);
});
it("reports a failed target list independently of the loaded inventory", async () => {
  requests(url => url.pathname === "/api/targets" ? new Response("Unavailable", { status: 503 }) : undefined);
  render(<SupplyChainPage />);
  await inventoryReady();
  expect((await screen.findByRole("alert")).textContent).toContain("Failed to load targets (HTTP 503)");
});
it("retains a failed advisory assessment across component and finding tabs", async () => {
  const audit = report("critical-review", true);
  audit.summary.owaspA06Status = "FAIL";
  requests(url => url.pathname === "/api/supply-chain" ? Response.json(audit) : undefined);
  render(<SupplyChainPage />);
  await screen.findByText("critical-review@1.0.0");
  fireEvent.click(button("Input components (2)"));
  expect(screen.queryByText("Fixture advisory")).toBeNull();
  fireEvent.click(button("CVE Findings (1)"));
  expect(screen.getByText("Fixture advisory")).toBeTruthy();
  fireEvent.click(button("Load sample manifest"));
  fireEvent.change(screen.getByRole("combobox", { name: "Select dependency ecosystem" }), { target: { value: "pypi" } });
  expect(screen.getByLabelText<HTMLTextAreaElement>("Custom requirements.txt manifest").value).toContain("urllib3==");
});
