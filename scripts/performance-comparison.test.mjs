import { test } from 'node:test';
import assert from 'node:assert/strict';
import { comparePerformance } from '../src/lib/stress/performanceComparison.ts';
import { parseK6Summary } from '../src/lib/stress/k6Summary.ts';
import { evaluateLaunch } from '../src/lib/stress/launchReadiness.ts';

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
const budget = { latencyIncreaseMs: 0, throughputLossRps: 0, httpFailureIncreasePp: 0, checkFailureIncreasePp: 0 };
const input = () => ({ baseline: report(), candidate: report({ day: 18 }), baselineScope: 'old revision', candidateScope: 'new revision', comparable: true, minimumDurationSec: 60, budget });
const compare = (changes = {}) => comparePerformance({ ...input(), ...changes });

test('equal independent observations meet zero budgets; improvements have correct signs', () => {
  assert.equal(compare().verdict, 'WITHIN_BUDGET');
  const result = compare({ baseline: report({ failures: 36, checks: 1 }), candidate: report({ day: 18, count: 4200, latency: 350 }) });
  assert.equal(result.verdict, 'WITHIN_BUDGET');
  assert.deepEqual(result.rows.map((row) => row.change), [-50, 10, -1, -1]);
});
test('reports worsening in each metric, with rates measured in percentage points', () => {
  const result = compare({ candidate: report({ day: 18, count: 3000, failures: 30, latency: 450, checks: 2 }) });
  assert.equal(result.verdict, 'BUDGET_EXCEEDED');
  assert.deepEqual(result.rows.map((row) => row.change), [50, -10, 1, 2]);
  assert.ok(result.rows.every((row) => !row.passed));
});
test('exact budget boundaries pass; a small real excess fails', () => {
  const candidate = report({ day: 18, count: 3000, failures: 30, latency: 450, checks: 2 });
  const allowed = { latencyIncreaseMs: 50, throughputLossRps: 10, httpFailureIncreasePp: 1, checkFailureIncreasePp: 2 };
  assert.equal(compare({ candidate, budget: allowed }).verdict, 'WITHIN_BUDGET');
  assert.equal(compare({ candidate, budget: { ...allowed, latencyIncreaseMs: 49.999 } }).verdict, 'BUDGET_EXCEEDED');
  const boundary = compare({ baseline: report({ failures: 36 }), candidate: report({ day: 18, failures: 108 }), budget: { ...budget, httpFailureIncreasePp: 2 } });
  assert.equal(boundary.verdict, 'WITHIN_BUDGET');
});
test('rejects duplicate extracted reports, absent scopes and unconfirmed comparison', () => {
  for (const changes of [{ candidate: report() }, { baselineScope: ' ' }, { candidateScope: '' }, { candidateScope: ' old revision ' }, { comparable: false }]) {
    const result = compare(changes);
    assert.equal(result.verdict, 'INCOMPLETE');
    assert.equal(result.rows.length, 0);
    assert.ok(result.reasons.length > 0);
  }
});
test('blocks mismatched tools, execution modes and insufficient observation duration', () => {
  for (const changes of [{ candidate: report({ day: 18, version: 'different' }) }, { candidate: report({ day: 18, execution: 'cloud' }) }, { candidate: report({ day: 18, duration: 59 }) }, { minimumDurationSec: NaN }, { minimumDurationSec: 0 }]) {
    assert.equal(compare(changes).verdict, 'INCOMPLETE');
  }
});
test('unknown or dropped work and absent application checks never pass comparison', () => {
  for (const changes of [{ dropped: null }, { dropped: 1 }, { checks: null }]) {
    assert.equal(compare({ candidate: report({ day: 18, ...changes }) }).verdict, 'INCOMPLETE');
    assert.equal(compare({ baseline: report(changes) }).verdict, 'INCOMPLETE');
  }
});
test('invalid budgets and non-finite throughput never yield a positive verdict', () => {
  for (const changes of [{ latencyIncreaseMs: -1 }, { throughputLossRps: Infinity }, { httpFailureIncreasePp: 101 }, { checkFailureIncreasePp: NaN }]) {
    assert.equal(compare({ budget: { ...budget, ...changes } }).verdict, 'INCOMPLETE');
  }
  assert.equal(compare({ candidate: report({ day: 18, duration: Number.MIN_VALUE }), minimumDurationSec: Number.MIN_VALUE }).verdict, 'INCOMPLETE');
});
test('comparison success cannot override an absolute launch failure', () => {
  const candidate = report({ day: 18, latency: 600 });
  assert.equal(compare({ baseline: report({ latency: 700 }), candidate }).verdict, 'WITHIN_BUDGET');
  const plan = { peakVisitsPerMinute: 600, requestsPerVisit: 4, headroomMultiplier: 1.5, p95LimitMs: 500, successTargetPct: 99.9, minimumDurationSec: 60 };
  assert.equal(evaluateLaunch(plan, { ...candidate.observation, source: 'new revision', representative: true }).verdict, 'NOT_MET');
});
