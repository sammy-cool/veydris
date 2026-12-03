import { EventEmitter } from "node:events";
import { randomBytes } from "node:crypto";

export interface SystemEvent {
  id: string;
  workspaceId?: string;
  type: "TARGET_UPDATED" | "VULN_STATUS_CHANGED" | "SCAN_PROGRESS" | "AUDIT_RECORDED";
  timestamp: string;
  data: Record<string, unknown>;
}

const globalEvents = globalThis as unknown as {
  __veydris_event_bus?: EventEmitter;
};

export const systemEventBus: EventEmitter =
  globalEvents.__veydris_event_bus ?? new EventEmitter();

// Allow up to 100 concurrent SSE listeners without warning
systemEventBus.setMaxListeners(100);

if (process.env.NODE_ENV !== "production") {
  globalEvents.__veydris_event_bus = systemEventBus;
}

/**
 * Broadcasts an event to all connected dashboard SSE streams.
 */
export function broadcastSystemEvent(
  type: SystemEvent["type"],
  data: Record<string, unknown>,
  workspaceId?: string
) {
  const event: SystemEvent = {
    id: `EVT-${Date.now()}-${randomBytes(3).toString("hex")}`,
    workspaceId,
    type,
    timestamp: new Date().toISOString(),
    data,
  };

  systemEventBus.emit("system_event", event);
  return event;
}
