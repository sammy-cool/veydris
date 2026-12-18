import { test } from 'node:test';
import assert from 'node:assert/strict';
import { evaluateScenarioAssessment, LAUNCH_SCENARIOS } from '../src/lib/stress/launchReadiness.ts';
import { parseK6Summary } from '../src/lib/stress/k6Summary.ts';

// Synthetic aggregates exercising the real parser; these are not performance measurements.
function report({ day = 17, count = 3600, failures = 0, latency = 400, duration = 60, dropped = 0, checks = 0, version = '2.2.0', execution = 'local' } = {}) {
  return parseK6Summary(JSON.stringify({
    version: '1.0.0', metadata: { k6Version: version, generatedAt: `2026-12-${day}T00:00:00Z` }, config: { execution, duration },
    results: {
      metrics: [
        { name: 'http_reqs', type: 'counter', contains: 'default', values: { count } },
        { name: 'http_req_failed', type: 'rate', contains: 'default', values: { matches: failures, total: count, rate: failures / count } },
        { name: 'http_req_duration', type: 'trend', contains: 'time', values: { 'p(95)': latency } },
        ...(dropped === null ? [] : [{ name: 'dropped_iterations', type: 'counter', contains: 'default', values: { count: dropped } }]),
      ],
      ...(checks === null ? {} : { checks: { metrics: [{ name: 'checks_failed', type: 'rate', contains: 'default', values: { matches: checks, total: 100, rate: checks / 100 } }] } }),
    },
  }));
}
const plan = { peakVisitsPerMinute: 600, requestsPerVisit: 4, headroomMultiplier: 1.5, p95LimitMs: 500, successTargetPct: 99.9, minimumDurationSec: 60 };
const scope = 'revision abc, staging, checkout';
const evidence = () => ({
  baseline: { minimumRps: 30, minimumDurationSec: 60, reference: 'normal run', reviewed: true, summary: report({ day: 13, count: 1800 }) },
  peak: { minimumRps: NaN, minimumDurationSec: NaN, reference: 'peak run', reviewed: true, summary: report({ day: 14 }) },
  burst: { minimumRps: 90, minimumDurationSec: 30, reference: 'burst run', reviewed: true, summary: report({ day: 15, duration: 30, count: 2700 }) },
  endurance: { minimumRps: 30, minimumDurationSec: 600, reference: 'endurance run', reviewed: true, summary: report({ day: 16, duration: 600, count: 18000 }) },
  recovery: { minimumRps: 30, minimumDurationSec: 60, reference: 'post-load run after endurance', reviewed: true, summary: report({ day: 17, count: 1800 }) },
});
const assess = (observations = evidence(), assumptions = plan, releaseScope = scope) => evaluateScenarioAssessment(assumptions, releaseScope, observations);

test('five independent observations meet their own criteria without pooling rates or percentiles', () => {
  const result = assess();
  assert.equal(result.verdict, 'MET_FOR_SCENARIOS');
  assert.equal(result.met, 5);
  assert.deepEqual(result.scenarios.map((row) => row.policy.minimumRps), [30, 60, 90, 30, 30]);
  assert.deepEqual(result.scenarios.map((row) => row.result.throughput), [30, 60, 90, 30, 30]);
});
test('missing reports and missing confirmation block a complete verdict', () => {
  for (const scenario of LAUNCH_SCENARIOS) {
    const observations = evidence();
    observations[scenario].summary = null;
    assert.equal(assess(observations).verdict, 'INCOMPLETE');
    assert.equal(assess(observations).incomplete, 1);
    observations[scenario] = { ...evidence()[scenario], reviewed: false };
    assert.equal(assess(observations).verdict, 'INCOMPLETE');
  }
  assert.equal(assess(evidence(), plan, ' ').verdict, 'INCOMPLETE');
});
test('failure has precedence over incomplete evidence', () => {
  const observations = evidence();
  observations.baseline.summary = null;
  observations.peak.summary = report({ day: 14, latency: 501 });
  const result = assess(observations);
  assert.equal(result.verdict, 'NOT_MET');
  assert.equal(result.failed, 1);
  assert.equal(result.incomplete, 1);
});
test('duplicate extracted reports cannot count toward two scenarios', () => {
  const observations = evidence();
  observations.recovery.summary = observations.baseline.summary;
  const result = assess(observations);
  assert.equal(result.verdict, 'INCOMPLETE');
  assert.equal(result.incomplete, 2);
  assert.ok(result.scenarios[0].reasons.some((reason) => reason.includes('same extracted report')));
});
test('peak policy cannot be replaced by a lower custom target', () => {
  const observations = evidence();
  observations.peak.minimumRps = 1;
  observations.peak.minimumDurationSec = 1;
  observations.peak.summary = report({ day: 14, count: 3599 });
  const result = assess(observations);
  assert.equal(result.verdict, 'NOT_MET');
  assert.equal(result.scenarios[1].policy.minimumRps, 60);
});
test('invalid scenario targets and short endurance or weak burst are incomplete', () => {
  for (const [scenario, changes] of [['burst', { minimumRps: 60 }], ['endurance', { minimumDurationSec: 60 }], ['baseline', { minimumRps: 0 }], ['recovery', { minimumDurationSec: Infinity }], ['baseline', { minimumRps: NaN }]]) {
    const observations = evidence();
    Object.assign(observations[scenario], changes);
    assert.equal(assess(observations).verdict, 'INCOMPLETE');
  }
  assert.equal(assess(evidence(), { ...plan, headroomMultiplier: 0 }).verdict, 'INCOMPLETE');
});
test('missing metrics remain unknown; reported failed checks and drops fail the assessment', () => {
  for (const changes of [{ dropped: null }, { checks: null }]) {
    const observations = evidence();
    observations.peak.summary = report({ day: 14, ...changes });
    assert.equal(assess(observations).verdict, 'INCOMPLETE');
  }
  for (const changes of [{ dropped: 1 }, { checks: 1 }, { failures: 4 }, { duration: 59 }]) {
    const observations = evidence();
    observations.peak.summary = report({ day: 14, ...changes });
    assert.equal(assess(observations).verdict, 'NOT_MET');
  }
});
test('fractional rate boundary is not changed by converting to visits per minute', () => {
  const observations = evidence();
  observations.baseline.minimumRps = 1 / 7;
  observations.baseline.minimumDurationSec = 7;
  observations.baseline.summary = report({ day: 13, duration: 7, count: 1 });
  assert.equal(assess(observations).verdict, 'MET_FOR_SCENARIOS');
});
