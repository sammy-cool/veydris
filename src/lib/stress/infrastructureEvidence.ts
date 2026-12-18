import type { K6Timeline } from "./k6Timeline";

export const MAX_RESOURCE_BYTES = 1024 * 1024;
export const RESOURCE_METRICS = {
  cpu: { label: "CPU utilization", inputUnit: "ratio (0–1)", unit: "%", multiplier: 100, max: 100 },
  memory: { label: "Memory utilization", inputUnit: "ratio (0–1)", unit: "%", multiplier: 100, max: 100 },
  pool: { label: "Database connection pool utilization", inputUnit: "ratio (0–1)", unit: "%", multiplier: 100, max: 100 },
  databaseLatency: { label: "Database latency (query-defined statistic)", inputUnit: "seconds", unit: "ms", multiplier: 1000, max: Number.MAX_VALUE },
} as const;
export type ResourceMetric = keyof typeof RESOURCE_METRICS;
/** Values retain source units (ratio or seconds) until presentation. */
export interface ResourceSample { timeMs: number; sourceValue: number }
export interface ResourceSeries { metric: ResourceMetric; samples: ResourceSample[] }
type JsonRecord = Record<string, unknown>;

function isRecord(value: unknown): value is JsonRecord {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function hasAnnotations(value: unknown): boolean {
  return value !== undefined && (!Array.isArray(value) || value.length > 0);
}

function readMatrix(text: string): unknown[] {
  if (new TextEncoder().encode(text).byteLength > MAX_RESOURCE_BYTES) throw new Error("Resource report exceeds 1 MiB.");
  const parsed: unknown = JSON.parse(text);
  if (!isRecord(parsed) || parsed.status !== "success" || !isRecord(parsed.data) || parsed.data.resultType !== "matrix") {
    throw new Error("Choose a successful Prometheus range-query JSON response.");
  }
  if (hasAnnotations(parsed.warnings) || hasAnnotations(parsed.infos)) throw new Error("Review query warnings or annotations and export a clean response first.");
  const result = parsed.data.result;
  if (!Array.isArray(result) || result.length !== 1) throw new Error("Export exactly one scoped float series; multiple instances must be selected or aggregated explicitly in the source query.");
  const series: unknown = result[0];
  if (!isRecord(series) || !isRecord(series.metric) || !Array.isArray(series.values) || series.histograms !== undefined || !series.values.length) {
    throw new Error("Expected a nonempty float series, not a histogram or empty query.");
  }
  return series.values;
}

function readSample(raw: unknown, metric: ResourceMetric): ResourceSample {
  if (!Array.isArray(raw) || raw.length !== 2 || typeof raw[0] !== "number" || typeof raw[1] !== "string" || !/^[+\-.\dEe]+$/.test(raw[1])) {
    throw new Error("Invalid or non-finite Prometheus sample.");
  }
  const timeMs = raw[0] * 1000;
  const config = RESOURCE_METRICS[metric];
  const sourceValue = Number(raw[1]);
  if (!Number.isFinite(timeMs) || Math.abs(timeMs) > 8.64e15 || !validLimit(sourceValue * config.multiplier, metric)) throw new Error("Sample is outside the selected metric's supported range or units.");
  return { timeMs, sourceValue };
}

/** A selected query's labels are deliberately not retained. Metric meaning and scope are user-attested. */
export function parseResourceSeries(text: string, metric: ResourceMetric): ResourceSeries {
  const samples = readMatrix(text).map((raw) => readSample(raw, metric));
  for (let index = 1; index < samples.length; index += 1) {
    if (samples[index].timeMs <= samples[index - 1].timeMs) throw new Error("Sample timestamps must be strictly increasing without duplicates.");
  }
  return { metric, samples };
}

export function validLimit(value: number, metric: ResourceMetric): boolean {
  return Number.isFinite(value) && value >= 0 && value <= RESOURCE_METRICS[metric].max;
}

export interface ResourceWindow {
  start: string;
  end: string;
  p95Ms: number | null;
  latencySamples: number;
  resourceSamples: number;
  maxResource: number | null;
  status: "overlap" | "resource-only" | "latency-only" | "neither" | "unknown";
}

function classify(p95: number | null, max: number | null, latencyLimit: number, resourceLimit: number): ResourceWindow["status"] {
  if (p95 === null || max === null) return "unknown";
  if (p95 > latencyLimit && max > resourceLimit) return "overlap";
  if (p95 > latencyLimit) return "latency-only";
  if (max > resourceLimit) return "resource-only";
  return "neither";
}

/** Align evaluation timestamps only; neither interpolation nor a causal/statistical claim. */
export function alignResourceEvidence(timeline: K6Timeline, series: ResourceSeries, latencyLimit: number, resourceLimit: number) {
  if (!Number.isFinite(latencyLimit) || latencyLimit <= 0 || !validLimit(resourceLimit, series.metric)) throw new Error("Enter valid observation limits.");
  const multiplier = RESOURCE_METRICS[series.metric].multiplier;
  const first = Date.parse(timeline.firstSample);
  const last = Date.parse(timeline.lastSample);
  const eligible = series.samples.filter((sample) => sample.timeMs >= first && sample.timeMs <= last);
  let cursor = 0;
  let included = 0;
  const windows: ResourceWindow[] = timeline.windows.map((window) => {
    const start = Date.parse(window.start);
    const end = Date.parse(window.end);
    while (cursor < eligible.length && eligible[cursor].timeMs < start) cursor += 1;
    let resourceSamples = 0;
    let maxSource: number | null = null;
    while (cursor < eligible.length && eligible[cursor].timeMs < end) {
      const value = eligible[cursor].sourceValue;
      maxSource = maxSource === null ? value : Math.max(maxSource, value);
      resourceSamples += 1;
      cursor += 1;
    }
    included += resourceSamples;
    return { start: window.start, end: window.end, p95Ms: window.p95Ms, latencySamples: window.latencySamples, resourceSamples,
      maxResource: maxSource === null ? null : maxSource * multiplier, status: classify(window.p95Ms, maxSource, latencyLimit, resourceLimit / multiplier) };
  });
  return { metric: series.metric, latencyLimit, resourceLimit, excludedSamples: series.samples.length - included, windows };
}
