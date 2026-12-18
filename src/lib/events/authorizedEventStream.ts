/** Workspace events are delivered only after a fresh authorization decision. */
export const EVENT_STREAM_LIMITS = {
  heartbeatMs: 20_000,
  authorizationMs: 5_000,
  bufferBytes: 65_536,
  pendingFrames: 16,
} as const;

type WorkspaceEvent = { workspaceId?: string; type: string };
type StreamOptions = {
  workspaceId: string;
  signal: AbortSignal;
  authorize: () => Promise<boolean>;
  subscribe: (listener: (event: WorkspaceEvent) => void) => () => void;
  heartbeatMs?: number;
  authorizationMs?: number;
};

async function authorizeWithDeadline(authorize: StreamOptions["authorize"], ms: number): Promise<boolean> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      Promise.resolve().then(authorize),
      new Promise<false>((resolve) => { timer = setTimeout(() => resolve(false), ms); }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

export function createAuthorizedEventStream(options: StreamOptions): ReadableStream<Uint8Array> {
  const encoder = new TextEncoder();
  const { bufferBytes, pendingFrames } = EVENT_STREAM_LIMITS;
  let dispose = () => {};

  return new ReadableStream<Uint8Array>({
    start(controller) {
      let closed = false;
      let running = false;
      let queuedBytes = 0;
      const pending: Uint8Array[] = [];
      let heartbeat: ReturnType<typeof setInterval> | undefined;
      let unsubscribe: (() => void) | undefined;

      dispose = () => {
        if (closed) return;
        closed = true;
        clearInterval(heartbeat);
        unsubscribe?.();
        options.signal.removeEventListener("abort", onAbort);
        pending.length = 0;
        queuedBytes = 0;
      };

      function stop() {
        if (closed) return;
        dispose();
        // Discard unread buffered frames rather than drain them after authorization fails.
        controller.error(new Error("Workspace event stream closed"));
      }

      function onAbort() {
        stop();
      }

      function deliver(frame: Uint8Array): boolean {
        if (frame.byteLength > (controller.desiredSize ?? 0)) {
          stop();
          return false;
        }
        controller.enqueue(frame);
        return true;
      }

      async function drain() {
        if (running || closed) return;
        running = true;
        try {
          while (!closed && pending.length > 0) {
            const frame = pending.shift()!;
            queuedBytes -= frame.byteLength;
            const allowed = await authorizeWithDeadline(options.authorize, options.authorizationMs ?? EVENT_STREAM_LIMITS.authorizationMs);
            if (closed) return;
            if (!allowed) { stop(); return; }
            if (!deliver(frame)) return;
          }
        } catch {
          stop();
        } finally {
          running = false;
        }
      }

      function schedule(frame: Uint8Array) {
        if (closed) return;
        if (pending.length >= pendingFrames || queuedBytes + frame.byteLength > bufferBytes) {
          stop();
          return;
        }
        pending.push(frame);
        queuedBytes += frame.byteLength;
        void drain();
      }

      function onEvent(event: WorkspaceEvent) {
        if (event.workspaceId !== options.workspaceId) return;
        try {
          schedule(encoder.encode(`event: ${event.type.toLowerCase()}\ndata: ${JSON.stringify(event)}\n\n`));
        } catch {
          stop();
        }
      }

      if (options.signal.aborted) { stop(); return; }
      // The route has already authorized the initial connection; this frame carries no workspace data.
      deliver(encoder.encode(`retry: 5000\nevent: connected\ndata: ${JSON.stringify({ status: "connected", timestamp: new Date().toISOString() })}\n\n`));
      unsubscribe = options.subscribe(onEvent);
      heartbeat = setInterval(() => {
        if (!running && pending.length === 0) schedule(encoder.encode(": ping\n\n"));
      }, options.heartbeatMs ?? EVENT_STREAM_LIMITS.heartbeatMs);
      options.signal.addEventListener("abort", onAbort, { once: true });
    },
    cancel() { dispose(); },
  }, { highWaterMark: bufferBytes, size: (frame) => frame.byteLength });
}
