import { z } from "zod";
import { singlePagePath } from "./pageEvidence";

export const localTrafficAttemptLimit = 30;
export const localTrafficP95Minimum = 20;
const windowMs = 30_000;
const requestMs = 3_000;
const spacingMs = 1_000;
// The report stores differences between fractional monotonic clock readings.
const clockEpsilon = 0.000001;
const reservedPath = /^\/(?:admin|auth|login|logout|register|reset-password)(?:\/|$)/i;
const count = z.number().int().min(0).max(localTrafficAttemptLimit);
const outcomes = ["matched", "http-status", "mismatch", "oversize", "timeout", "connection", "cancelled"] as const;
const elapsed = z.number().min(0).max(Number.MAX_SAFE_INTEGER);

export function isLocalTrafficPath(path: string) {
  return path.length <= 129 && singlePagePath.test(path) && !reservedPath.test(path);
}

const attemptSchema = z.strictObject({
  startedAfterMs: z.number().min(0).lt(windowMs),
  durationMs: elapsed,
  // Node can report a three-digit wire status outside the standard HTTP range.
  status: z.number().int().min(0).max(999).nullable(),
  outcome: z.enum(outcomes),
});

function validAttempt({ outcome, status, startedAfterMs, durationMs }: z.infer<typeof attemptSchema>) {
  const deadline = Math.min(requestMs, windowMs - startedAfterMs);
  // The timer uses whole milliseconds and may fire just before this relative deadline.
  if (outcome === "timeout") return durationMs >= deadline - 1;
  if (outcome === "cancelled") return status === null || status === 200;
  if (durationMs >= deadline + clockEpsilon) return false;

  switch (outcome) {
    case "matched":
    case "mismatch":
    case "oversize":
      return status === 200;
    case "http-status":
      return status !== null && status !== 200;
    case "connection":
      return status === null || status === 200;
  }
}

const reportSchema = z.strictObject({
  format: z.literal("veydris-traffic-local-1"),
  runnerVersion: z.literal(1),
  startedAt: z.iso.datetime({ precision: 3 }),
  path: z.string().refine(isLocalTrafficPath),
  elapsedMs: elapsed,
  stopReason: z.enum(["attempt-limit", "time-limit", "http-status", "mismatch", "oversize", "timeout", "connection", "cancelled"]),
  counts: z.strictObject({ attempted: count, completed: count, matched: count, failed: count, cancelled: count, unsent: count }),
  attempts: z.array(attemptSchema).max(localTrafficAttemptLimit),
});

function validStop({ attempts, elapsedMs, stopReason }: z.infer<typeof reportSchema>) {
  const last = attempts.at(-1);
  const reachedLimit = attempts.length === localTrafficAttemptLimit;
  const onlyMatches = !last || last.outcome === "matched";
  switch (stopReason) {
    case "attempt-limit":
      return reachedLimit && onlyMatches;
    case "time-limit":
      return !reachedLimit && onlyMatches && elapsedMs >= windowMs;
    case "cancelled":
      return last?.outcome === "cancelled" || (!reachedLimit && last?.outcome === "matched");
    default:
      return stopReason === last?.outcome;
  }
}

export const localTrafficSchema = reportSchema.refine(report => {
  const { attempts, counts, elapsedMs } = report;
  const cancelled = attempts.filter(attempt => attempt.outcome === "cancelled").length;
  const matched = attempts.filter(attempt => attempt.outcome === "matched").length;
  const completed = attempts.length - cancelled;
  return validStop(report) && counts.attempted === attempts.length && counts.unsent === localTrafficAttemptLimit - attempts.length
    && counts.completed === completed && counts.cancelled === cancelled && counts.matched === matched && counts.failed === completed - matched
    && attempts.every((attempt, index) => {
      const previous = attempts[index - 1];
      return attempt.startedAfterMs + attempt.durationMs <= elapsedMs + clockEpsilon
        && (attempt.outcome === "matched" || index === attempts.length - 1)
        && (!previous || attempt.startedAfterMs + clockEpsilon >= previous.startedAfterMs + Math.max(spacingMs, previous.durationMs))
        && validAttempt(attempt);
    });
}, "Attempt events do not agree with the local runner’s timing, outcomes or totals.");

export type LocalTrafficEvidence = z.infer<typeof localTrafficSchema>;

export function summarizeLocalTraffic(report: LocalTrafficEvidence) {
  const samples = report.attempts.filter(sample => sample.outcome === "matched")
    .map(sample => sample.durationMs).sort((first, second) => first - second);
  const rate = report.counts.attempted >= 2 ? report.counts.attempted * 1000 / report.elapsedMs : null;
  return {
    rate: Number.isFinite(rate) ? rate : null,
    p50: samples.length ? samples[Math.ceil(samples.length * 0.5) - 1] : null,
    p95: samples.length >= localTrafficP95Minimum ? samples[Math.ceil(samples.length * 0.95) - 1] : null,
  };
}
