import { expect, vi } from "vitest";
import type { CurrentUserSession } from "@/hooks/useCurrentUser";

export const workspaceSession = {
  name: "Workspace Owner",
  email: "owner@example.test",
  role: "ADMIN",
  initials: "WO",
  workspaceId: "workspace-a",
  workspaceName: "Fixture Workspace",
  loaded: true,
} satisfies CurrentUserSession;

type Handler = (url: URL, init: RequestInit) => Response | Promise<Response> | undefined;

export function stubWorkspaceFetch(handler: Handler) {
  const unexpected: string[] = [];
  const fetch = vi.fn(async (input: string, init: RequestInit = {}) => {
    const response = handler(new URL(input, window.location.origin), init);
    if (response) return response;
    unexpected.push(`${init.method ?? "GET"} ${input}`);
    return new Response(null, { status: 500 });
  });
  vi.stubGlobal("fetch", fetch);
  return {
    fetch,
    writes() {
      return fetch.mock.calls
        .filter(([, init]) => init?.method && init.method !== "GET")
        .map(([url, init]) => ({
          url,
          method: init?.method,
          body: init?.body ? JSON.parse(String(init.body)) : undefined,
        }));
    },
    assertExpectedRequests() {
      expect(unexpected).toEqual([]);
    },
  };
}
