import { describe, expect, it, vi } from "vitest";
import { readScanStream } from "@/components/scans/readScanStream";
import type { ScanJobDto } from "@/types";

const completedScan: ScanJobDto = {
  id: "completed-scan", targetId: "target-1", targetName: "Authorized target",
  profile: "FAST_RECON", status: "COMPLETED", findingsCount: 0, durationSec: 2,
  logs: ["Audit complete"], createdAt: "2026-01-01T00:00:00.000Z",
};

function stream(chunks: Uint8Array[], cancel = vi.fn()) {
  return new ReadableStream<Uint8Array>({
    start(controller) {
      for (const chunk of chunks) controller.enqueue(chunk);
      controller.close();
    },
    cancel,
  });
}

function textStream(value: string) {
  return stream([new TextEncoder().encode(value)]);
}

describe("Scan stream completion and interruption", () => {
  it("decodes split UTF-8 messages and CRLF frames before accepting persisted completion", async () => {
    const start = { type: "START", message: "Checking café", progress: 0 };
    const complete = { type: "COMPLETE", message: "Audit complete", scanJob: completedScan };
    const bytes = new TextEncoder().encode(`: heartbeat\r\n\r\ndata:${JSON.stringify(start)}\r\n\r\ndata: ${JSON.stringify(complete)}\r\n\r\n`);
    const body = stream(Array.from(bytes, (byte) => new Uint8Array([byte])));
    const receive = vi.fn();

    await readScanStream(body, receive);

    expect(receive.mock.calls.map(([event]) => event)).toEqual([start, complete]);
    expect(body.locked).toBe(false);
  });

  it("reports a dropped connection instead of treating partial logs as a completed run", async () => {
    const log = { type: "LOG", message: "Headers inspected", progress: 20 };
    const body = textStream(`data: ${JSON.stringify(log)}\n\n`);
    const receive = vi.fn();

    await expect(readScanStream(body, receive)).rejects.toThrow(/ended before completion.*Refresh scan history/);
    expect(receive).toHaveBeenCalledWith(log);
    expect(body.locked).toBe(false);
  });

  it("surfaces a server error and never accepts a later completion in that response", async () => {
    const body = textStream(`data: ${JSON.stringify({ type: "ERROR", message: "The scan queue is full." })}\n\ndata: ${JSON.stringify({ type: "COMPLETE", scanJob: completedScan })}\n\n`);
    const receive = vi.fn();

    await expect(readScanStream(body, receive)).rejects.toThrow("The scan queue is full.");
    expect(receive).not.toHaveBeenCalled();
    expect(body.locked).toBe(false);
  });

  it("rejects an absent body, malformed telemetry and an unconfirmed completion record", async () => {
    await expect(readScanStream(null, vi.fn())).rejects.toThrow(/did not include/);
    await expect(readScanStream(textStream("data: {broken\n\n"), vi.fn())).rejects.toThrow(/invalid telemetry/);
    await expect(readScanStream(textStream("data: null\n\n"), vi.fn())).rejects.toThrow(/invalid event/);
    await expect(readScanStream(textStream('data: {"type":"COMPLETE","scanJob":{"id":"pending","status":"RUNNING"}}\n\n'), vi.fn())).rejects.toThrow(/did not confirm/);
  });

  it("preserves transport errors and releases the reader even when cancellation rejects", async () => {
    const error = new Error("Network connection lost");
    const body = new ReadableStream<Uint8Array>({ start(controller) { controller.error(error); } });

    await expect(readScanStream(body, vi.fn())).rejects.toBe(error);
    expect(body.locked).toBe(false);
  });
});
