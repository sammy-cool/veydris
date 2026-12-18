import type { ScanJobDto } from "@/types";

export type ScanStreamEvent =
  | { type: "START" | "LOG"; message: string; progress?: number }
  | { type: "FINDING"; evidenceMode?: "SIMULATED" | "NETWORK_RUN"; finding: { severity: string; title: string; affectedUrl: string } }
  | { type: "COMPLETE"; message: string; scanJob: ScanJobDto }
  | { type: "ERROR"; message: string };

const interruptedMessage = "The scan connection ended before completion. Refresh scan history to check the run before starting another scan.";

function parseScanMessage(message: string): ScanStreamEvent | null {
  const data = message.split(/\r?\n/)
    .filter((line) => line.startsWith("data:"))
    .map((line) => line.slice(5).replace(/^ /, ""))
    .join("\n");
  if (!data) return null;

  let event: ScanStreamEvent;
  try {
    event = JSON.parse(data);
  } catch {
    throw new Error("The scan stream returned invalid telemetry. Refresh scan history to check the run.");
  }
  if (!event || typeof event !== "object" || typeof event.type !== "string") {
    throw new Error("The scan stream returned an invalid event.");
  }
  if (event.type === "ERROR") {
    throw new Error(event.message || "Scan failed during execution.");
  }
  if (event.type === "COMPLETE" && (!event.scanJob?.id || !["COMPLETED", "SIMULATED"].includes(event.scanJob.status))) {
    throw new Error("The scan stream did not confirm a completed scan record.");
  }
  return event;
}

/** Consume the scan endpoint's SSE messages; EOF alone does not confirm a scan. */
export async function readScanStream(
  body: ReadableStream<Uint8Array> | null,
  onEvent: (event: ScanStreamEvent) => void
): Promise<void> {
  if (!body) throw new Error("The scan response did not include a telemetry stream.");
  const reader = body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) throw new Error(interruptedMessage);
      buffer += decoder.decode(value, { stream: true });
      const messages = buffer.split(/\r?\n\r?\n/);
      buffer = messages.pop() || "";

      for (const message of messages) {
        const event = parseScanMessage(message);
        if (!event) continue;
        onEvent(event);
        if (event.type === "COMPLETE") return;
      }
    }
  } finally {
    // Closing a completed or failed stream must not leave its response locked.
    await reader.cancel().catch(() => undefined);
    reader.releaseLock();
  }
}
