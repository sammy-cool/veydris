import { systemEventBus, SystemEvent } from "@/lib/events/systemEventBus";
import { enforceRbac } from "@/lib/auth/rbac";

export const dynamic = "force-dynamic";

/**
 * Real-Time System Event Stream:
 * Provides continuous Server-Sent Events (SSE) updates to dashboards
 * for live targets posture, vulnerability remediation, and audit activity.
 */
export async function GET(req: Request) {
  const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR", "AUDITOR"]);
  if (!rbac.allowed) {
    return rbac.errorResponse!;
  }

  const encoder = new TextEncoder();

  const stream = new ReadableStream({
    start(controller) {
      // Send initial heartbeat
      controller.enqueue(
        encoder.encode(`event: connected\ndata: ${JSON.stringify({ status: "connected", timestamp: new Date().toISOString() })}\n\n`)
      );

      const onEvent = (event: SystemEvent) => {
        if (event.workspaceId && event.workspaceId !== rbac.auth.workspaceId) {
          return;
        }
        try {
          controller.enqueue(
            encoder.encode(`event: ${event.type.toLowerCase()}\ndata: ${JSON.stringify(event)}\n\n`)
          );
        } catch {
          // Client disconnected
          cleanup();
        }
      };

      systemEventBus.on("system_event", onEvent);

      // Keepalive heartbeat every 20 seconds
      const heartbeat = setInterval(() => {
        try {
          controller.enqueue(encoder.encode(`: ping\n\n`));
        } catch {
          cleanup();
        }
      }, 20000);

      let closed = false;
      const cleanup = () => {
        if (closed) return;
        closed = true;
        clearInterval(heartbeat);
        systemEventBus.off("system_event", onEvent);
        req.signal.removeEventListener("abort", cleanup);
        try {
          controller.close();
        } catch {
          // Stream controller may already be closed
        }
      };

      req.signal.addEventListener("abort", cleanup);
    },
  });

  return new Response(stream, {
    headers: {
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
    },
  });
}
