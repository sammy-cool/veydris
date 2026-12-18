import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseK6Summary, MAX_K6_SUMMARY_BYTES } from '../src/lib/stress/k6Summary.ts';
import { evaluateLaunch } from '../src/lib/stress/launchReadiness.ts';

// Synthetic schema-shaped fixtures: no real target traffic or measured performance claims.
function fixture() {
  return {
    version: '1.0.0', metadata: { k6Version: '2.2.0', generatedAt: '2026-12-17T00:00:00Z' },
    config: { execution: 'local', duration: 60 },
    results: {
      metrics: [
        { name: 'http_reqs', type: 'counter', contains: 'default', values: { count: 3600 } },
        { name: 'http_req_failed', type: 'rate', contains: 'default', values: { matches: 3, total: 3600, rate: 3 / 3600 } },
        { name: 'http_req_duration', type: 'trend', contains: 'time', values: { 'p(95)': 500 } },
        { name: 'dropped_iterations', type: 'counter', contains: 'default', values: { count: 0 } },
      ],
      checks: { metrics: [{ name: 'checks_failed', type: 'rate', contains: 'default', values: { matches: 0, total: 3600, rate: 0 } }] },
    },
  };
}
const plan = { peakVisitsPerMinute: 600, requestsPerVisit: 4, headroomMultiplier: 1.5, p95LimitMs: 500, successTargetPct: 99.9, minimumDurationSec: 60 };
const parse = (value) => parseK6Summary(JSON.stringify(value));
const evaluate = (value, representative = true) => evaluateLaunch(plan, { ...parse(value).observation, source: 'synthetic fixture', representative });

test('imports schema v1 aggregate counts, duration, p95 and explicit zero dropped work', () => {
  const result = parse(fixture());
  assert.deepEqual(result.observation, { completed: 3600, failed: 3, p95Ms: 500, durationSec: 60, droppedWork: 'none', businessChecks: 'passed' });
  assert.equal(result.generatedAt, '2026-12-17T00:00:00.000Z');
  assert.equal(evaluate(fixture()).verdict, 'MET_FOR_RUN');
  assert.equal(evaluate(fixture(), false).verdict, 'INCOMPLETE');
});
test('never equates missing dropped iterations or application checks with zero', () => {
  const data = fixture();
  data.results.metrics.pop();
  assert.equal(parse(data).droppedIterations, null);
  assert.equal(evaluate(data).verdict, 'INCOMPLETE');
  const other = fixture();
  delete other.results.checks;
  assert.equal(parse(other).businessChecks, null);
  assert.equal(evaluate(other).verdict, 'INCOMPLETE');
});
test('failed application checks and dropped work override otherwise passing HTTP results', () => {
  const data = fixture();
  data.results.checks.metrics[0].values = { matches: 1, total: 3600, rate: 1 / 3600 };
  assert.equal(evaluate(data).verdict, 'NOT_MET');
  const other = fixture();
  other.results.metrics[3].values.count = 1;
  assert.equal(evaluate(other).verdict, 'NOT_MET');
});
test('rejects inconsistent counts, rate and missing p95 instead of inventing data', () => {
  for (const changes of [{ matches: 3601 }, { total: 3599 }, { rate: 0.2 }, { matches: -1 }, { matches: 1.5 }, { rate: '0' }]) {
    const data = fixture();
    Object.assign(data.results.metrics[1].values, changes);
    assert.throws(() => parse(data));
  }
  const data = fixture();
  delete data.results.metrics[2].values['p(95)'];
  assert.throws(() => parse(data), /p\(95\)/);
});
test('rejects duplicate aggregates, wrong metric type and empty sample', () => {
  const data = fixture();
  data.results.metrics.push(data.results.metrics[0]);
  assert.throws(() => parse(data), /exactly one/);
  const other = fixture();
  other.results.metrics[2].contains = 'default';
  assert.throws(() => parse(other), /Unexpected metric type/);
  const empty = fixture();
  empty.results.metrics[0].values.count = 0;
  assert.throws(() => parse(empty), /non-empty sample/);
});
test('rejects unsupported schemas, bad timestamps, durations and oversized or malformed files', () => {
  for (const version of ['2.0.0', undefined]) assert.throws(() => parse({ ...fixture(), version }), /schema 1.0.0/);
  const data = fixture();
  data.metadata.generatedAt = 'invalid';
  assert.throws(() => parse(data), /timestamp/);
  const other = fixture();
  other.config.duration = 0;
  assert.throws(() => parse(other), /positive finite/);
  assert.throws(() => parseK6Summary(' '.repeat(MAX_K6_SUMMARY_BYTES + 1)), /1 MiB/);
  assert.throws(() => parseK6Summary('{'), SyntaxError);
  assert.throws(() => parseK6Summary('null'), /summary object/);
});
test('official schema example semantics: rate matches true failure events, not success', () => {
  const data = fixture();
  data.results.metrics[0].values.count = 1500;
  data.results.metrics[1].values = { matches: 1470, total: 1500, rate: 0.98 };
  const result = parse(data);
  assert.equal(result.observation.failed, 1470);
  assert.ok(evaluate(data).successPct < 2.1);
});
