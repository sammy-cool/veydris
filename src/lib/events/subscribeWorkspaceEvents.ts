const DEFAULT_WORKSPACE_EVENT_TYPES = [
  "SCAN_PROGRESS",
  "TARGET_UPDATED",
  "VULN_STATUS_CHANGED",
  "AUDIT_RECORDED",
] as const;

export function subscribeWorkspaceEvents(
  onRelevantEvent: () => void,
  eventTypes: readonly string[] = DEFAULT_WORKSPACE_EVENT_TYPES
): () => void {
  if (typeof window === "undefined" || typeof EventSource === "undefined") {
    return () => {};
  }

  let eventSource: EventSource | null = null;
  try {
    eventSource = new EventSource("/api/events");
    const allowed = new Set(eventTypes);
    const handler = (rawEvent: MessageEvent) => {
      try {
        const parsed = JSON.parse(rawEvent.data) as { type?: string };
        if (!parsed.type || allowed.has(parsed.type)) {
          onRelevantEvent();
        }
      } catch {
        // Ignore non-JSON or heartbeat payloads
      }
    };

    // A reconnect can follow dropped frames; refresh from authoritative API state.
    let connected = false;
    eventSource.addEventListener("connected", () => {
      if (connected) onRelevantEvent();
      connected = true;
    });

    // Listen to both unnamed 'message' frames and backend's named 'event: <type>' frames
    eventSource.onmessage = handler;
    for (const type of eventTypes) {
      eventSource.addEventListener(type.toLowerCase(), handler as EventListener);
    }
  } catch (err) {
    console.warn("EventSource unavailable for live dashboard updates", err);
  }

  return () => {
    if (eventSource) {
      eventSource.close();
    }
  };
}
