import { readFileSync, statSync } from "node:fs";
import { resolve } from "node:path";
import { MAX_K6_SUMMARY_BYTES, parseK6Summary } from "../src/lib/stress/k6Summary";
import { comparePerformance } from "../src/lib/stress/performanceComparison";

function readSummary(path: string) {
  const info = statSync(path);
  if (!info.isFile() || info.size > MAX_K6_SUMMARY_BYTES) {
    throw new Error("Choose a regular k6 summary file up to 1 MiB.");
  }
  return parseK6Summary(readFileSync(path, "utf8"));
}

function compare(args: string[]) {
  const [before, after, confirmation] = args;
  if (args.length !== 3 || !before || !after || confirmation !== "--comparable") {
    throw new Error("Confirm matching conditions with npm run regression:local -- before.json after.json --comparable");
  }
  const baseline = readSummary(before);
  const candidate = readSummary(after);
  const result = comparePerformance({
    baseline, candidate, baselineScope: resolve(before), candidateScope: resolve(after),
    comparable: true, minimumDurationSec: 60,
    budget: { latencyIncreaseMs: 0, throughputLossRps: 0, httpFailureIncreasePp: 0, checkFailureIncreasePp: 0 },
  });
  if (result.verdict === "INCOMPLETE") throw new Error(result.reasons.join(" "));
  const failedChecks = Boolean(baseline.businessChecks?.failed || candidate.businessChecks?.failed);
  const passed = result.verdict === "WITHIN_BUDGET" && !failedChecks;
  console.log(JSON.stringify({ passed, failedChecks, comparison: result }, null, 2));
  return passed ? 0 : 1;
}

try {
  process.exitCode = compare(process.argv.slice(2));
} catch (error) {
  console.error(error instanceof Error ? error.message : "Unable to compare the supplied reports.");
  process.exitCode = 2;
}
