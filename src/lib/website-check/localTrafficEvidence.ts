import { z } from "zod";
import { singlePagePath } from "./pageEvidence";

const ceiling = 30;
const count = z.number().int().min(0).max(ceiling);
const outcomes = ["matched", "http-status", "mismatch", "oversize", "timeout", "connection", "cancelled"] as const;
const elapsed = z.number().min(0).max(120_000);

export const localTrafficSchema = z.strictObject({
  format: z.literal("veydris-traffic-local-1"),
  runnerVersion: z.literal(1),
  startedAt: z.iso.datetime(),
  path: z.string().max(129).regex(singlePagePath),
  elapsedMs: elapsed,
  stopReason: z.enum(["attempt-limit", "time-limit", ...outcomes.filter(outcome => outcome !== "matched")]),
  counts: z.strictObject({ attempted: count, completed: count, matched: count, failed: count, cancelled: count, unsent: count }),
  attempts: z.array(z.strictObject({
    startedAfterMs: z.number().min(0).lt(30_000),
    durationMs: elapsed,
    status: z.number().int().min(100).max(599).nullable(),
    outcome: z.enum(outcomes),
  })).max(ceiling),
}).refine(({ attempts, counts, elapsedMs, stopReason }) => {
  const cancelled = attempts.filter(attempt => attempt.outcome === "cancelled").length;
  const matched = attempts.filter(attempt => attempt.outcome === "matched").length;
  const completed = attempts.length - cancelled;
  const last = attempts.at(-1);
  const validReason = ["time-limit", "cancelled"].includes(stopReason) ||
    (stopReason === "attempt-limit" ? attempts.length === ceiling && last?.outcome === "matched" : stopReason === last?.outcome);
  return validReason && counts.attempted === attempts.length && counts.unsent === ceiling - attempts.length
    && counts.completed === completed && counts.cancelled === cancelled && counts.matched === matched && counts.failed === completed - matched
    && attempts.every((attempt, index) => attempt.startedAfterMs + attempt.durationMs <= elapsedMs
      && (!index || attempt.startedAfterMs >= attempts[index - 1].startedAfterMs + 1000)
      && (attempt.outcome === "matched" ? attempt.status === 200 : index === attempts.length - 1));
}, "Attempt events do not agree with the run totals.");

export type LocalTrafficEvidence = z.infer<typeof localTrafficSchema>;

export function summarizeLocalTraffic(report: LocalTrafficEvidence) {
  const samples = report.attempts.filter(sample => sample.outcome === "matched")
    .map(sample => sample.durationMs).sort((first, second) => first - second);
  return {
    rate: report.elapsedMs > 0 ? report.counts.attempted * 1000 / report.elapsedMs : null,
    p50: samples.length ? samples[Math.ceil(samples.length * 0.5) - 1] : null,
    p95: samples.length >= 20 ? samples[Math.ceil(samples.length * 0.95) - 1] : null,
  };
}
