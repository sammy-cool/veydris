import type { RunObservation } from "./launchReadiness";

export const MAX_K6_SUMMARY_BYTES = 1024 * 1024;

export interface ImportedK6Summary {
  schemaVersion: "1.0.0";
  k6Version: string;
  generatedAt: string;
  execution: "local" | "cloud";
  observation: Omit<RunObservation, "source" | "representative">;
  droppedIterations: number | null;
  businessChecks: { failed: number; total: number } | null;
}

type JsonRecord = Record<string, unknown>;

function record(value: unknown): JsonRecord {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error("Expected a k6 summary object. Export a machine-readable summary, not a time-series log.");
  }
  return value as JsonRecord;
}

function positiveNumber(value: unknown, label: string): number {
  if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) throw new Error(`${label} must be a positive finite number.`);
  return value;
}

function count(value: unknown, label: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) throw new Error(`${label} must be a non-negative whole number.`);
  return value;
}

function metricValues(metrics: unknown, name: string, type: string, contains: string, required = true): JsonRecord | null {
  if (!Array.isArray(metrics)) throw new Error("The summary metric array is missing or invalid.");
  const matches = metrics.map(record).filter((metric) => metric.name === name);
  if (matches.length === 0 && !required) return null;
  if (matches.length !== 1) throw new Error(`Expected exactly one aggregate ${name} metric.`);
  const metric = matches[0];
  if (metric.type !== type || metric.contains !== contains) throw new Error(`Unexpected metric type for ${name}.`);
  return record(metric.values);
}

function requiredMetric(metrics: unknown, name: string, type: string, contains = "default"): JsonRecord {
  const values = metricValues(metrics, name, type, contains);
  if (!values) throw new Error(`Missing ${name}.`);
  return values;
}

function rateCounts(values: JsonRecord, name: string) {
  const failed = count(values.matches, `${name}.matches`);
  const total = count(values.total, `${name}.total`);
  const rate = values.rate;
  if (failed > total || total === 0 || typeof rate !== "number" || !Number.isFinite(rate) || rate < 0 || rate > 1 || Math.abs(rate - failed / total) > 1e-9) {
    throw new Error(`Inconsistent ${name} counts or rate.`);
  }
  return { failed, total };
}

function readMetadata(summary: JsonRecord): Pick<ImportedK6Summary, "k6Version" | "generatedAt" | "execution"> & { durationSec: number } {
  const metadata = record(summary.metadata);
  const config = record(summary.config);
  const { k6Version, generatedAt } = metadata;
  const { execution } = config;
  if (typeof k6Version !== "string" || !k6Version.trim() || k6Version.length > 80 || typeof generatedAt !== "string" || !Number.isFinite(Date.parse(generatedAt))) {
    throw new Error("Missing or invalid k6 version or generation timestamp.");
  }
  if (execution !== "local" && execution !== "cloud") throw new Error("Unknown k6 execution mode.");
  return { k6Version, generatedAt: new Date(generatedAt).toISOString(), execution, durationSec: positiveNumber(config.duration, "Test run duration") };
}

function readHttpMetrics(metrics: unknown) {
  const completed = count(requiredMetric(metrics, "http_reqs", "counter").count, "HTTP requests");
  const errors = rateCounts(requiredMetric(metrics, "http_req_failed", "rate"), "http_req_failed");
  if (completed === 0 || errors.total !== completed) throw new Error("HTTP request and failure counts must cover the same non-empty sample.");
  const p95Ms = requiredMetric(metrics, "http_req_duration", "trend", "time")["p(95)"];
  if (typeof p95Ms !== "number" || !Number.isFinite(p95Ms) || p95Ms < 0) throw new Error("A finite, non-negative HTTP p(95) latency in milliseconds is required.");
  return { completed, failed: errors.failed, p95Ms };
}

function readBusinessChecks(results: JsonRecord) {
  if (results.checks === undefined) return null;
  const checks = record(results.checks);
  if (checks.metrics === undefined) return null;
  const values = metricValues(checks.metrics, "checks_failed", "rate", "default", false);
  return values ? rateCounts(values, "checks_failed") : null;
}

/** Extract the subset of k6 machine-readable summary v1 used by the planner. No network or schema fetching. */
export function parseK6Summary(text: string): ImportedK6Summary {
  if (new TextEncoder().encode(text).byteLength > MAX_K6_SUMMARY_BYTES) throw new Error("Summary exceeds the 1 MiB import limit.");
  const summary = record(JSON.parse(text));
  if (summary.version !== "1.0.0") throw new Error("Only k6 machine-readable summary schema 1.0.0 is supported. Legacy exports are not supported.");
  const { durationSec, k6Version, generatedAt, execution } = readMetadata(summary);
  const results = record(summary.results);
  const http = readHttpMetrics(results.metrics);
  const dropped = metricValues(results.metrics, "dropped_iterations", "counter", "default", false);
  const droppedIterations = dropped ? count(dropped.count, "Dropped iterations") : null;
  const businessChecks = readBusinessChecks(results);
  let droppedWork: RunObservation["droppedWork"] = "unknown";
  if (droppedIterations !== null) droppedWork = droppedIterations === 0 ? "none" : "some";
  let businessCheckStatus: RunObservation["businessChecks"] = "unknown";
  if (businessChecks) businessCheckStatus = businessChecks.failed === 0 ? "passed" : "failed";
  return {
    schemaVersion: "1.0.0", k6Version, generatedAt, execution, droppedIterations, businessChecks,
    observation: { durationSec, ...http, droppedWork, businessChecks: businessCheckStatus },
  };
}
