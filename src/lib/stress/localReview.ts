import { BRAND } from "@/config/brand";
import { normalizeBuildRevision } from "@/config/build-revision.mjs";
import type { GitHubCommitEvidence } from "@/lib/review/githubCommit";

type Sample = { status: number | string; ms: number; revision?: string };
type Phase = { parallel: number; samples: Sample[] };
const successful = (s: Sample) => typeof s.status === "number" && s.status >= 200 && s.status < 300;

function observedBuild(phases: Phase[]) {
  const revisions = phases.flatMap(({ samples }) =>
    samples.map(({ revision }) => normalizeBuildRevision(revision)));
  const known = new Set(revisions.filter(revision => revision !== null));
  const [revision] = known;
  if (known.size > 1) return { state: "mixed" } as const;
  if (!revision) return { state: "unknown" } as const;
  if (revisions.includes(null)) return { state: "partial" } as const;
  return { state: "consistent", revision } as const;
}

function invalidSample({ ms, status, revision }: Sample) {
  return !Number.isSafeInteger(ms) || ms < 0 ||
    (revision !== undefined && !normalizeBuildRevision(revision)) ||
    !(typeof status === "number" && Number.isInteger(status) && status >= 100 && status <= 599) &&
    !["oversize", "timeout", "connection"].includes(status as string);
}

export function review(text: string) {
  const { format, path, started, phases } = JSON.parse(text);
  if (format !== "local-http-1" || typeof path !== "string" || !/^\/[a-zA-Z0-9/_-]{0,128}$/.test(path) ||
      typeof started !== "string" || new Date(started).toISOString() !== started ||
      !Array.isArray(phases) || ![1, 2].includes(phases.length)) throw Error();
  const rows = phases.map(({ parallel, samples }: Phase, index) => {
    if (parallel !== [1, 4][index] || !Array.isArray(samples) || !samples.length ||
        samples.length > 20 || samples.length % parallel || samples.some(invalidSample)) throw Error();
    const failure = samples.find(s => !successful(s));
    if (failure ? index !== phases.length - 1 || !samples.slice(0, -parallel).every(successful)
      : samples.length !== 20 || phases.length !== 2) throw Error();
    const times = samples.filter(successful).map(s => s.ms).sort((a, b) => a - b);
    return { parallel, count: samples.length, passed: times.length, failure,
      p95: times[Math.ceil(times.length * 0.95) - 1] };
  });
  const failed = rows[rows.length - 1].failure;
  let advice: string;
  if (failed) {
    const issue = failed.status;
    if (issue === "oversize") advice = "Response exceeded 1 MiB. Inspect the payload or choose a smaller route.";
    else if (issue === "timeout") advice = "No complete response within 3 seconds. Check the request trace for slow queries or upstream waits.";
    else if (issue === "connection") advice = "Check that your app is running on this port and accepts local HTTP.";
    else if (Number(issue) >= 500) advice = "Look up this request in the server error log before repeating the test.";
    else if (issue === 429) advice = "Rate limit reached. Pause and review the configured quota.";
    else advice = "Check the path and status in your browser. Use a public read-only route without redirects or sign-in.";
    advice = "Stopped (" + issue + "). " + advice;
  } else {
    const delta = rows[1].p95 - rows[0].p95;
    advice = delta > 0
      ? "P95 rose by " + delta + " ms. Repeat the run. If the slowdown persists, compare CPU usage, database pool waits and downstream timings during the two phases."
      : "No P95 increase in this sample. Check the absolute times against your latency goal. Repeat with a representative journey on staging.";
  }
  return { path: String(path), started, rows, advice, stopped: Boolean(failed), build: observedBuild(phases) };
}

export type Run = ReturnType<typeof review>;
const buildLabels = {
  consistent: "Every sample reported the same build revision.",
  mixed: "Samples reported different build revisions.",
  partial: "Only some samples reported a build revision.",
  unknown: "No sample reported a build revision.",
} satisfies Record<Run["build"]["state"], string>;

export function measuredBuildLabel(build: Run["build"]) {
  return build.state === "consistent"
    ? `Reported build ${build.revision.slice(0, 12)} · ${buildLabels.consistent}`
    : buildLabels[build.state];
}

function uncertainBuild(run: Run) {
  return run.build.state === "mixed" || run.build.state === "partial";
}

export const goals = {
  launch: "Check a first release",
  change: "Verify a change",
  speed: "Investigate a slowdown",
};
export type Goal = keyof typeof goals;
export type Outcome = "unknown" | "passed" | "failed";
export type Evidence = {
  goal: Goal; limit: number; current?: Run; baseline?: Run;
  matched: boolean; outcome: Outcome; journey: string; observation: string;
};

function compare(e: Evidence, gaps: string[]) {
  const { current, baseline } = e;
  const deltas: number[] = [];
  if (e.goal !== "launch") {
    if (!baseline || baseline.stopped) gaps.push("Import a completed run from the earlier build.");
    else if (uncertainBuild(baseline)) gaps.push("Repeat the earlier run against one build that reports its revision on every sample.");
    else if (current && !current.stopped && !uncertainBuild(current)) {
      if (baseline.path !== current.path || baseline.started >= current.started)
        gaps.push("Use an earlier baseline from the same route. Duplicate or reversed runs cannot be compared.");
      else if (!e.matched) gaps.push("Confirm the same app, machine, test data and cache conditions.");
      else current.rows.forEach((row, i) => deltas.push(row.p95 - baseline.rows[i].p95));
    }
  }
  return deltas;
}

function summarize(blockers: string[], gaps: string[], deltas: number[]) {
  if (blockers.length) return "Fix before proceeding";
  if (gaps.length) return "Evidence missing";
  if (deltas.some(d => d > 0)) return "Repeat the slower run";
  return "Local criteria met";
}

export function assess(e: Evidence) {
  const blockers: string[] = [];
  const gaps: string[] = [];
  const { current } = e;
  const validLimit = Number.isSafeInteger(e.limit) && e.limit > 0;
  if (!validLimit) gaps.push("Set your maximum acceptable P95 in milliseconds.");
  if (!current) gaps.push("Measure this build and import the local report.");
  else if (current.stopped) blockers.push(current.advice);
  else if (uncertainBuild(current)) {
    gaps.push("Repeat the current run against one build that reports its revision on every sample.");
  } else {
    for (const row of current.rows) {
      if (validLimit && row.p95 > e.limit) blockers.push(
        "At " + row.parallel + " concurrent request(s), P95 exceeded your limit by " +
        Number((row.p95 - e.limit).toFixed(2)) + " ms. Check the slow request trace and repeat after the fix.");
    }
  }
  const deltas = compare(e, gaps);
  if (e.outcome === "failed") blockers.push("Fix the failed user journey and repeat it on the corrected build.");
  if (e.outcome === "unknown" || !e.journey.trim() || !e.observation.trim())
    gaps.push("Record the expected result and what actually happened in your browser.");
  return { blockers, gaps, deltas, verdict: summarize(blockers, gaps, deltas) };
}

export type ReviewTarget = { id: string; name: string; environment: string };
export type ReviewContext = { target: ReviewTarget; commitUrl: string | null; gitHubCommit?: GitHubCommitEvidence };

export function releaseReviewMarkdown(evidence: Evidence, result: ReturnType<typeof assess>) {
  const { current, limit, goal, outcome, journey, observation } = evidence;
  const observedPass = outcome === "passed" && journey.trim() && observation.trim();
  const verifiedOutcome = observedPass ? "Matched expectation" : "Not verified";
  const browserOutcome = outcome === "failed" ? "Failed" : verifiedOutcome;

  const lines = [
    "### Veydris release review",
    "",
    `**${result.verdict}** · ${goals[goal]}`,
    "",
    `- Browser check (reported by reviewer): ${browserOutcome}`,
  ];
  if (Number.isSafeInteger(limit) && limit > 0) lines.push(`- P95 limit: ${limit} ms`);

  if (current) {
    lines.push(`- Current run: ${buildLabels[current.build.state]}`);
    if (goal !== "launch" && evidence.baseline) {
      lines.push(`- Earlier run: ${buildLabels[evidence.baseline.build.state]}`);
    }
    lines.push("", "| Requests at once | Successful responses | Current P95 | Earlier P95 | Change |",
      "| ---: | ---: | ---: | ---: | ---: |");
    current.rows.forEach((row, index) => {
      const delta = result.deltas[index];
      let earlier = "—";
      let change = "—";
      if (delta !== undefined) {
        const sign = delta > 0 ? "+" : "";
        earlier = `${row.p95 - delta} ms`;
        change = `${sign}${delta} ms`;
      }
      const p95 = row.passed ? `${row.p95} ms` : "—";
      lines.push(`| ${row.parallel} | ${row.passed}/${row.count} | ${p95} | ${earlier} | ${change} |`);
    });
  }

  if (result.blockers.length) lines.push("", "**Blockers**", ...result.blockers.map(item => `- ${item}`));
  if (result.gaps.length) lines.push("", "**Missing evidence**", ...result.gaps.map(item => `- ${item}`));
  lines.push("", "_P95 uses successful local HTTP responses. The browser outcome is manually reported. Production capacity and security are unverified._", "", `[Open-source project and documentation](${BRAND.githubRepoUrl})`, "");
  return lines.join("\n");
}
