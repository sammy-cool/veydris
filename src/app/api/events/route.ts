import { systemEventBus } from "@/lib/events/systemEventBus";
import { enforceRbac } from "@/lib/auth/rbac";
import { validateRequestAuth } from "@/lib/auth/apiKeyValidator";
import { createAuthorizedEventStream } from "@/lib/events/authorizedEventStream";

export const dynamic = "force-dynamic";

/** Workspace-scoped SSE; revalidate the original principal before each delivery. */
export async function GET(req: Request) {
  const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR", "AUDITOR"]);
  if (!rbac.allowed) return rbac.errorResponse!;

  const initial = rbac.auth;
  const stream = createAuthorizedEventStream({
    workspaceId: initial.workspaceId,
    signal: req.signal,
    authorize: async () => {
      const current = await validateRequestAuth(req, { recordUsage: false });
      return current.authenticated && current.workspaceId === initial.workspaceId &&
        current.source === initial.source && current.userRole === initial.userRole &&
        current.userId === initial.userId && current.userEmail === initial.userEmail &&
        current.keyId === initial.keyId;
    },
    subscribe: (listener) => {
      systemEventBus.on("system_event", listener);
      return () => { systemEventBus.off("system_event", listener); };
    },
  });

  return new Response(stream, {
    headers: {
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "private, no-store, no-transform",
      Connection: "keep-alive",
    },
  });
}
