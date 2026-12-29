import { test } from 'node:test';
import assert from 'node:assert/strict';
import { evaluateLaunch, manualObservationSignature, reviewedManualObservation } from '../src/lib/stress/launchReadiness.ts';
import { evaluateEngineeringReview, infrastructureMatchesLaunchLimit, REVIEW_AREAS, reviewSignature } from '../src/lib/stress/engineeringReview.ts';

const plan = { peakVisitsPerMinute: 600, requestsPerVisit: 4, headroomMultiplier: 1.5, p95LimitMs: 500, successTargetPct: 99.9, minimumDurationSec: 60 };
const observation = { source: 'Synthetic fixture / staging', durationSec: 60, completed: 3600, failed: 0, p95Ms: 350, droppedWork: 'none', businessChecks: 'passed' };
const confirmation = manualObservationSignature(plan, observation);
const scope = 'release A / staging';
const key = JSON.stringify(plan);
const snapshots = () => Object.fromEntries(REVIEW_AREAS.map(area => [area, { area, releaseScope: scope, sourceScope: scope, policyKey: key, capturedAt: '2026-12-19T12:00:00Z', status: 'met', explanation: 'Synthetic fixture', evidence: {} }]));

test('manual review requires the exact acknowledgement', () => {
  assert.equal(evaluateLaunch(plan, reviewedManualObservation(plan, observation, '')).verdict, 'INCOMPLETE');
  assert.equal(evaluateLaunch(plan, reviewedManualObservation(plan, observation, confirmation)).verdict, 'MET_FOR_RUN');
});
test('changing any manual evidence field invalidates acknowledgement', () => {
  for (const change of [{ source: 'another report' }, { durationSec: 61 }, { completed: 3601 }, { failed: 1 }, { p95Ms: 351 }, { droppedWork: 'unknown' }, { businessChecks: 'unknown' }]) {
    assert.equal(reviewedManualObservation(plan, { ...observation, ...change }, confirmation).representative, false);
  }
});
test('changing any demand or acceptance input invalidates acknowledgement', () => {
  for (const field of Object.keys(plan)) {
    assert.equal(reviewedManualObservation({ ...plan, [field]: plan[field] + 0.01 }, observation, confirmation).representative, false);
  }
});
test('missing or unknown application checks cannot pass manual review; failures take precedence', () => {
  const { businessChecks: _checks, ...missing } = observation;
  for (const evidence of [missing, { ...observation, businessChecks: 'unknown' }]) {
    const reviewed = reviewedManualObservation(plan, evidence, manualObservationSignature(plan, evidence));
    assert.equal(reviewed.representative, true);
    assert.equal(evaluateLaunch(plan, reviewed).verdict, 'INCOMPLETE');
  }
  assert.equal(evaluateLaunch(plan, reviewedManualObservation(plan, { ...observation, businessChecks: 'failed' }, '')).verdict, 'NOT_MET');
});
test('every snapshot must match release scope, including infrastructure', () => {
  for (const area of REVIEW_AREAS) {
    const items = snapshots();
    items[area].sourceScope = 'another environment';
    const result = evaluateEngineeringReview(scope, items, reviewSignature(scope, items, key), key);
    assert.equal(result.confirmed, false);
    assert.equal(result.verdict, 'INCOMPLETE');
  }
});
test('an incomplete snapshot set cannot be marked confirmed even with matching serialized signature', () => {
  const items = snapshots(); delete items.infrastructure;
  assert.equal(evaluateEngineeringReview(scope, items, reviewSignature(scope, items, key), key).confirmed, false);
  items.security.status = 'blocked';
  assert.equal(evaluateEngineeringReview(scope, items, '', key).verdict, 'BLOCKERS_RECORDED');
});
test('infrastructure capture requires the exact positive finite launch latency objective', () => {
  assert.equal(infrastructureMatchesLaunchLimit(500, 500), true);
  for (const [actual, required] of [[501, 500], [499, 500], [0, 0], [Infinity, Infinity], [NaN, NaN]]) {
    assert.equal(infrastructureMatchesLaunchLimit(actual, required), false);
  }
});
