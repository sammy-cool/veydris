/** Browser-local analysis of k6 JSON output. No requests, storage or tag export. */
export const MAX_K6_TIMELINE_BYTES = 5 * 1024 * 1024;
export const MAX_TIMELINE_WINDOWS = 240;
export const TIMELINE_WINDOWS = [10, 30, 60, 300, 900] as const;
export type TimelineWindowSeconds = typeof TIMELINE_WINDOWS[number];

type Metric = "http_reqs" | "http_req_duration" | "http_req_failed" | "dropped_iterations";
type JsonRecord = Record<string, unknown>;
interface Point { metric: Metric; time: number; value: number }
interface Samples { requests: number[]; durations: number[]; failures: number[]; drops: number[] }
export interface TimelineWindow {
  start: string;
  end: string;
  requests: number | null;
  latencySamples: number;
  p95Ms: number | null;
  failureSamples: number;
  failed: number | null;
  failurePct: number | null;
  droppedIterations: number | null;
}
export interface K6Timeline {
  windowSeconds: TimelineWindowSeconds;
  firstSample: string;
  lastSample: string;
  windows: TimelineWindow[];
}

function isRecord(value: unknown): value is JsonRecord {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isMetric(value: string): value is Metric {
  return ["http_reqs", "http_req_duration", "http_req_failed", "dropped_iterations"].includes(value);
}

function readRecord(line: string, number: number): JsonRecord {
  let parsed: unknown;
  try { parsed = JSON.parse(line); } catch { throw new Error(`Invalid JSON on line ${number}.`); }
  if (!isRecord(parsed) || (parsed.type !== "Metric" && parsed.type !== "Point") || typeof parsed.metric !== "string" || !isRecord(parsed.data)) {
    throw new Error(`Invalid k6 record on line ${number}.`);
  }
  return parsed;
}

function readTime(value: unknown): number {
  // k6 emits RFC3339 timestamps, including fractional seconds and an explicit timezone.
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/.test(value)) return NaN;
  return Date.parse(value);
}

function validValue(metric: Metric, value: unknown): value is number {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) return false;
  if (metric === "http_req_failed") return value === 0 || value === 1;
  if (metric === "http_req_duration") return true;
  return Number.isSafeInteger(value);
}

function readPoint(line: string, number: number): Point | null {
  const record = readRecord(line, number);
  const metric = record.metric as string;
  if (record.type !== "Point" || !isMetric(metric)) return null;
  const data = record.data as JsonRecord;
  const time = readTime(data.time);
  if (!Number.isFinite(time) || !validValue(metric, data.value)) throw new Error(`Invalid ${metric} sample on line ${number}.`);
  return { metric, time, value: data.value };
}

function emptySamples(): Samples {
  return { requests: [], durations: [], failures: [], drops: [] };
}

function append(samples: Samples, point: Point): void {
  switch (point.metric) {
    case "http_reqs": samples.requests.push(point.value); break;
    case "http_req_duration": samples.durations.push(point.value); break;
    case "http_req_failed": samples.failures.push(point.value); break;
    case "dropped_iterations": samples.drops.push(point.value); break;
  }
}

function count(values: number[]): number | null {
  if (values.length === 0) return null;
  const total = values.reduce((sum, value) => sum + value, 0);
  if (!Number.isSafeInteger(total)) throw new Error("Counter sum exceeds the supported integer range.");
  return total;
}

/** Nearest-rank P95 on the raw samples for this window, not an average of percentiles. */
function p95(values: number[]): number | null {
  if (!values.length) return null;
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.ceil(sorted.length * 0.95) - 1];
}

function summarize(start: number, size: number, samples: Samples): TimelineWindow {
  const failed = count(samples.failures);
  return {
    start: new Date(start).toISOString(), end: new Date(start + size).toISOString(),
    requests: count(samples.requests), latencySamples: samples.durations.length, p95Ms: p95(samples.durations),
    failureSamples: samples.failures.length, failed,
    failurePct: failed === null ? null : failed / samples.failures.length * 100,
    droppedIterations: count(samples.drops),
  };
}

function collect(text: string, size: number) {
  const buckets = new Map<number, Samples>();
  let first = Infinity;
  let last = -Infinity;
  for (const [index, line] of text.split("\n").entries()) {
    if (!line.trim()) continue;
    const point = readPoint(line, index + 1);
    if (!point) continue;
    first = Math.min(first, point.time);
    last = Math.max(last, point.time);
    const key = Math.floor(point.time / size) * size;
    const samples = buckets.get(key) ?? emptySamples();
    append(samples, point);
    buckets.set(key, samples);
  }
  return { buckets, first, last };
}

/** Import a bounded snapshot. Empty windows mean no samples, not zero traffic. */
function parseSnapshot(text: string, windowSeconds: TimelineWindowSeconds): K6Timeline | null {
  if (!TIMELINE_WINDOWS.includes(windowSeconds)) throw new Error("Choose a supported window duration.");
  if (new TextEncoder().encode(text).byteLength > MAX_K6_TIMELINE_BYTES) throw new Error("Timeline exceeds the 5 MiB import limit.");
  const size = windowSeconds * 1000;
  const { buckets, first, last } = collect(text, size);
  if (!buckets.size) return null;
  const start = Math.floor(first / size) * size;
  const end = Math.floor(last / size) * size;
  const length = (end - start) / size + 1;
  if (length > MAX_TIMELINE_WINDOWS) throw new Error("Too many time windows. Choose a larger window or a shorter recording.");
  const windows = Array.from({ length }, (_, index) => {
    const key = start + index * size;
    return summarize(key, size, buckets.get(key) ?? emptySamples());
  });
  return { windowSeconds, firstSample: new Date(first).toISOString(), lastSample: new Date(last).toISOString(), windows };
}

/** Completed-file import still rejects recordings with no supported samples. */
export function parseK6Timeline(text: string, windowSeconds: TimelineWindowSeconds): K6Timeline {
  const timeline = parseSnapshot(text, windowSeconds);
  if (!timeline) throw new Error("No supported k6 metric samples found.");
  return timeline;
}

export interface LiveK6Snapshot {
  timeline: K6Timeline | null;
  readAt: string;
  bytes: number;
  pendingBytes: number;
}

/** Read only newline-terminated records: a writer may be halfway through a UTF-8 character. */
export async function readLiveK6Snapshot(file: Blob, windowSeconds: TimelineWindowSeconds): Promise<LiveK6Snapshot> {
  if (file.size > MAX_K6_TIMELINE_BYTES) throw new Error("Recording exceeds 5 MiB. Stop watching and use a bounded excerpt.");
  const bytes = new Uint8Array(await file.arrayBuffer());
  if (bytes.length > MAX_K6_TIMELINE_BYTES) throw new Error("Recording exceeds 5 MiB.");
  const boundary = bytes.lastIndexOf(10) + 1;
  const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes.subarray(0, boundary));
  return { timeline: parseSnapshot(text, windowSeconds), readAt: new Date().toISOString(), bytes: bytes.length, pendingBytes: bytes.length - boundary };
}

export type LiveK6Update =
  | { kind: "snapshot"; snapshot: LiveK6Snapshot }
  | { kind: "retry"; message: string }
  | { kind: "stopped"; message: string };

export interface K6FileSource { getFile(): Promise<Blob> }
export const LIVE_K6_POLL_MS = 5000;
const MAX_READ_RETRIES = 3;

export function isK6FileError(cause: unknown, name: "AbortError" | "NotReadableError"): boolean {
  return cause !== null && typeof cause === "object" && "name" in cause && cause.name === name;
}

/** Single in-flight read, explicit cancellation, and bounded retries for concurrent writes. */
export function watchK6Recording(source: K6FileSource, seconds: TimelineWindowSeconds, onUpdate: (update: LiveK6Update) => void, intervalMs = LIVE_K6_POLL_MS): () => void {
  let active = true;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let lastBytes = 0;
  let retries = 0;

  function stop() {
    active = false;
    clearTimeout(timer);
  }

  function readFailed(cause: unknown) {
    if (isK6FileError(cause, "NotReadableError") && retries < MAX_READ_RETRIES) {
      retries += 1;
      onUpdate({ kind: "retry", message: "Recording changed during the read. Last snapshot may be stale; retrying." });
      return;
    }
    stop();
    onUpdate({ kind: "stopped", message: "Unable to refresh the recording. Check file access, complete JSON records and the 5 MiB / window limits, then select it again." });
  }

  async function poll() {
    try {
      const file = await source.getFile();
      if (!active) return;
      if (file.size < lastBytes) {
        stop();
        onUpdate({ kind: "stopped", message: "The recording shrank. Select the new recording explicitly; previous evidence is not current." });
        return;
      }
      const snapshot = await readLiveK6Snapshot(file, seconds);
      if (!active) return;
      lastBytes = snapshot.bytes;
      retries = 0;
      onUpdate({ kind: "snapshot", snapshot });
    } catch (cause) {
      if (!active) return;
      readFailed(cause);
    }
    if (active) timer = setTimeout(() => { void poll(); }, intervalMs);
  }

  void poll();
  return stop;
}
