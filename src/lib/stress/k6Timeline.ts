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
  if (!buckets.size) throw new Error("No supported k6 metric samples found.");
  return { buckets, first, last };
}

/** Import a bounded snapshot. Empty windows mean no samples, not zero traffic. */
export function parseK6Timeline(text: string, windowSeconds: TimelineWindowSeconds): K6Timeline {
  if (!TIMELINE_WINDOWS.includes(windowSeconds)) throw new Error("Choose a supported window duration.");
  if (new TextEncoder().encode(text).byteLength > MAX_K6_TIMELINE_BYTES) throw new Error("Timeline exceeds the 5 MiB import limit.");
  const size = windowSeconds * 1000;
  const { buckets, first, last } = collect(text, size);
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
