// @vitest-environment jsdom

import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import ApiDocsPage from "@/app/dashboard/api-docs/page";
import { stubWorkspaceFetch } from "./fixtures/workspace-screen";

vi.mock("@/components/layout/TopHeader", () => ({ TopHeader: () => null }));

const spec = {
  openapi: "3.1.1",
  paths: {
    "/api/health": {
      get: { summary: "Read service status", description: "Instance availability" },
    },
    "/api/records": {
      parameters: [{ name: "limit", in: "query" }],
      delete: { summary: "Remove a record", tags: ["Records"] },
      put: { summary: "Replace a record", tags: ["Records"] },
      post: {
        summary: "Save a record", description: "Store an evidence note", tags: ["Records"],
        requestBody: { content: { "application/json": { schema: { properties: {
          label: { example: "Review fixture", default: "ignored" },
          team: { default: "engineering" },
          count: { type: "integer" },
          archived: { type: "boolean" },
          note: { type: "string" },
        } } } } },
      },
      get: {
        summary: "List records", tags: ["Records"],
        parameters: [{ name: "page", in: "query", description: "Page number" }, { name: "cursor", in: "query" }],
      },
    },
  },
};

let network: ReturnType<typeof stubWorkspaceFetch> | undefined;
function docs(response: () => Response | Promise<Response> = () => Response.json(spec)) {
  network = stubWorkspaceFetch((url, init) => {
    if (url.pathname === "/api/docs" && !init.method) return response();
  });
  return network;
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  network?.assertExpectedRequests();
  network = undefined;
});

it("loads operations in method order and exposes parameters and JSON examples on expansion", async () => {
  const pending = Promise.withResolvers<Response>();
  docs(() => pending.promise);
  const { container } = render(<ApiDocsPage />);
  expect(screen.getByText("Loading live OpenAPI endpoints...")).toBeTruthy();
  await act(async () => pending.resolve(Response.json(spec)));

  expect(screen.getByText("OpenAPI 3.1.1")).toBeTruthy();
  expect(screen.getByText(/5 documented operations/)).toBeTruthy();
  const endpoints = screen.getAllByRole("button", { name: /\/api\/(health|records)/ });
  expect(endpoints.map((button) => button.textContent?.match(/^(GET|POST|PUT|DELETE)/)?.[0]))
    .toEqual(["GET", "GET", "POST", "PUT", "DELETE"]);
  expect(endpoints[0].getAttribute("aria-expanded")).toBe("true");
  expect(container.querySelector("pre")?.textContent).toMatch(/curl -X GET "[^"]+\/api\/health"$/);

  expect(container.querySelector("pre")?.textContent).toContain(window.location.origin + "/api/health");

  fireEvent.click(endpoints[1]);
  expect(endpoints[0].getAttribute("aria-expanded")).toBe("false");
  expect(screen.getByText("?page (Page number) | ?cursor (query)")).toBeTruthy();

  fireEvent.click(endpoints[2]);
  const [body, command] = Array.from(container.querySelectorAll("pre"), (el) => el.textContent ?? "");
  expect(JSON.parse(body)).toEqual({
    label: "Review fixture", team: "engineering", count: 10, archived: false, note: "<note>",
  });
  expect(command).toContain('Authorization: Bearer <API_KEY>');
  expect(command).toContain('Content-Type: application/json');
  fireEvent.click(endpoints[2]);
  expect(container.querySelector("pre")).toBeNull();
});

it("intersects tag and search filters and restores the full list", async () => {
  const api = docs();
  const open = vi.spyOn(window, "open").mockReturnValue(null);
  render(<ApiDocsPage />);
  await screen.findByRole("button", { name: /Read service status/ });
  const search = screen.getByRole("textbox", { name: "Search API endpoints" });
  fireEvent.change(search, { target: { value: "EVIDENCE NOTE" } });
  expect(screen.getByRole("button", { name: /Save a record/ })).toBeTruthy();
  expect(screen.queryByRole("button", { name: /List records/ })).toBeNull();
  const system = screen.getByRole("button", { name: "System" });
  fireEvent.click(system);
  expect(system.getAttribute("aria-pressed")).toBe("true");
  expect(screen.getByText("No endpoints matching your search criteria.")).toBeTruthy();
  fireEvent.change(search, { target: { value: "" } });
  expect(screen.getByRole("button", { name: /Read service status/ })).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "All" }));
  expect(screen.getAllByRole("button", { name: /\/api\/(health|records)/ })).toHaveLength(5);
  fireEvent.click(screen.getByRole("button", { name: "OpenAPI Spec (JSON)" }));
  expect(open).toHaveBeenCalledWith("/api/docs", "_blank", "noopener,noreferrer");
  expect(api.writes()).toEqual([]);
});

it("copies the displayed example and shows confirmation only after a successful clipboard write", async () => {
  const writeText = vi.fn<(text: string) => Promise<void>>()
    .mockRejectedValueOnce(new Error("Clipboard denied"))
    .mockResolvedValueOnce(undefined);
  vi.stubGlobal("navigator", { clipboard: { writeText } });
  docs();
  const { container } = render(<ApiDocsPage />);
  const copy = await screen.findByRole("button", { name: "Copy cURL" });
  fireEvent.click(copy);
  await waitFor(() => expect(writeText).toHaveBeenCalledTimes(1));
  expect(screen.queryByRole("button", { name: "Copied!" })).toBeNull();
  fireEvent.click(copy);
  expect(await screen.findByRole("button", { name: "Copied!" })).toBeTruthy();
  expect(writeText).toHaveBeenLastCalledWith(container.querySelector("pre")?.textContent);
});

it.each([
  [() => Response.json({ error: "Spec service unavailable." }, { status: 503 }), "Spec service unavailable."],
  [() => Response.json({ openapi: "3.1.1", paths: [] }), "Invalid OpenAPI paths."],
])("distinguishes an unavailable schema from a successful empty search (%#)", async (response, message) => {
  docs(response);
  render(<ApiDocsPage />);
  expect((await screen.findByRole("alert")).textContent).toContain(message);
  expect(screen.queryByText("No endpoints matching your search criteria.")).toBeNull();
  expect(screen.queryByText(/0 documented operations/)).toBeNull();
});

it("recognizes a valid empty schema after loading finishes", async () => {
  docs(() => Response.json({ openapi: "3.1.1", paths: {} }));
  render(<ApiDocsPage />);
  expect(await screen.findByText("No endpoints matching your search criteria.")).toBeTruthy();
  expect(screen.getByText(/0 documented operations/)).toBeTruthy();
  expect(screen.queryByRole("alert")).toBeNull();
});

it("cancels the schema load when the explorer unmounts", async () => {
  const pending = Promise.withResolvers<Response>();
  const api = docs(() => pending.promise);
  const view = render(<ApiDocsPage />);
  const signal = api.fetch.mock.calls[0][1]?.signal;
  expect(signal?.aborted).toBe(false);
  view.unmount();
  expect(signal?.aborted).toBe(true);
  await act(async () => pending.resolve(Response.json(spec)));
});


it("shows the cookie file and HEAD option for a documented session-only operation", async () => {
  docs(() => Response.json({ openapi: "3.1.0", paths: {
    "/api/records": { head: { summary: "Inspect record headers", security: [{ cookieAuth: [] }] } },
  } }));
  const { container } = render(<ApiDocsPage />);
  await screen.findByRole("button", { name: /HEAD.*records/ });
  expect(container.querySelector("pre")?.textContent)
    .toBe(`curl --head "${window.location.origin}/api/records" --cookie session-cookies.txt`);
});
