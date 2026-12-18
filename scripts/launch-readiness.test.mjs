import { test } from 'node:test';
import assert from 'node:assert/strict';
import { evaluateLaunch, planLaunch } from '../src/lib/stress/launchReadiness.ts';

const plan = { peakVisitsPerMinute: 600, requestsPerVisit: 4, headroomMultiplier: 1.5, p95LimitMs: 500, successTargetPct: 99.9, minimumDurationSec: 60 };
const run = { source: 'synthetic test fixture, not a production observation', durationSec: 60, completed: 3600, failed: 3, p95Ms: 500, droppedWork: 'none', representative: true };

test('computes demand from explicitly supplied assumptions', () => {
  assert.deepEqual(planLaunch(plan), { peakRps: 40, designRps: 60 });
});
test('accepts a sufficient observation at the throughput and latency boundaries', () => {
  const result = evaluateLaunch(plan, run);
  assert.equal(result.verdict, 'MET_FOR_RUN');
  assert.equal(result.throughput, 60);
  assert.ok(result.successPct > 99.9);
  assert.ok(result.checks.every(check => check.passed === true));
});
test('rejects failing throughput, latency, success and duration independently', () => {
  for (const changes of [{ completed: 3599 }, { p95Ms: 501 }, { failed: 4 }, { durationSec: 59 }]) {
    assert.equal(evaluateLaunch(plan, { ...run, ...changes }).verdict, 'NOT_MET');
  }
});
test('never passes unknown, dropped or unrepresentative work', () => {
  assert.equal(evaluateLaunch(plan, { ...run, droppedWork: 'unknown' }).verdict, 'INCOMPLETE');
  assert.equal(evaluateLaunch(plan, { ...run, representative: false }).verdict, 'INCOMPLETE');
  assert.equal(evaluateLaunch(plan, { ...run, droppedWork: 'some' }).verdict, 'NOT_MET');
  assert.equal(evaluateLaunch(plan, { ...run, p95Ms: 501, droppedWork: 'unknown' }).verdict, 'NOT_MET');
});
test('invalid inputs cannot produce evidence', () => {
  for (const changes of [{ peakVisitsPerMinute: 0 }, { requestsPerVisit: NaN }, { headroomMultiplier: 0.9 }, { successTargetPct: 101 }, { p95LimitMs: Infinity }, { minimumDurationSec: -1 }, { peakVisitsPerMinute: 1e308, requestsPerVisit: 1e308 }]) {
    assert.equal(planLaunch({ ...plan, ...changes }), null);
  }
  for (const changes of [{ source: ' ' }, { durationSec: 0 }, { completed: 0 }, { completed: 1.5 }, { failed: -1 }, { failed: 3601 }, { p95Ms: NaN }, { droppedWork: 'invalid' }]) {
    assert.equal(evaluateLaunch(plan, { ...run, ...changes }), null);
  }
});
test('does not round away an error exceeding the selected objective', () => {
  const result = evaluateLaunch({ ...plan, successTargetPct: 99.99 }, { ...run, failed: 1 });
  assert.equal(result.verdict, 'NOT_MET');
});
