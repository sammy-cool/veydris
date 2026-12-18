import { test } from 'node:test';
import assert from 'node:assert/strict';
import { REVIEW_AREAS, evaluateEngineeringReview, reviewSignature, scenarioReviewStatus, regressionReviewStatus, infrastructureReviewStatus } from '../src/lib/stress/engineeringReview.ts';
const scope = 'release A / staging';
const policyKey = 'plan A';
const snapshots = () => Object.fromEntries(REVIEW_AREAS.map((area) => [area, { area, releaseScope: scope, sourceScope: scope, capturedAt: '2026-12-18T12:00:00Z', policyKey, status: 'met', explanation: 'Synthetic test fixture', evidence: {} }]));
const assess = (items, confirmation = '', scopeValue = scope, policy = policyKey) => evaluateEngineeringReview(scopeValue, items, confirmation, policy);

test('requires all four scoped snapshots and explicit final confirmation', () => {
  const items = snapshots();
  assert.equal(assess(items).verdict, 'INCOMPLETE');
  assert.equal(assess(items, reviewSignature(scope, items, policyKey)).verdict, 'REVIEW_RECORDED');
  for (const area of REVIEW_AREAS) {
    const missing = { ...items }; delete missing[area];
    assert.equal(assess(missing, reviewSignature(scope, missing, policyKey)).verdict, 'INCOMPLETE');
  }
});

test('known blockers take precedence over missing evidence and confirmation', () => {
  const items = snapshots(); items.security.status = 'blocked'; delete items.regression;
  assert.equal(assess(items).verdict, 'BLOCKERS_RECORDED');
});

test('scope changes, wrong area and blank source prevent a positive review', () => {
  const items = snapshots();
  assert.equal(assess(items, reviewSignature(scope, items, policyKey), 'release B').verdict, 'INCOMPLETE');
  for (const changes of [{ area: 'security' }, { sourceScope: ' ' }, { releaseScope: 'other' }]) {
    const changed = { ...items, scenarios: { ...items.scenarios, ...changes } };
    assert.equal(assess(changed, reviewSignature(scope, changed, policyKey)).verdict, 'INCOMPLETE');
  }
  assert.equal(assess(items, '', ' ').verdict, 'INCOMPLETE');
});

test('changed policy and replaced snapshot invalidate previous confirmation', () => {
  const items = snapshots(); const confirmation = reviewSignature(scope, items, policyKey);
  assert.equal(assess(items, confirmation, scope, 'plan B').verdict, 'INCOMPLETE');
  items.regression.evidence = { changed: true };
  assert.equal(assess(items, confirmation).verdict, 'INCOMPLETE');
  assert.equal(assess(items, reviewSignature(scope, items, policyKey)).verdict, 'REVIEW_RECORDED');
});

test('scenario and regression statuses preserve known failure and independent launch objectives', () => {
  assert.equal(scenarioReviewStatus('NOT_MET'), 'blocked');
  assert.equal(scenarioReviewStatus('INCOMPLETE'), 'incomplete');
  assert.equal(scenarioReviewStatus('MET_FOR_SCENARIOS'), 'met');
  assert.equal(regressionReviewStatus('WITHIN_BUDGET', 'NOT_MET'), 'blocked');
  assert.equal(regressionReviewStatus('BUDGET_EXCEEDED', undefined), 'blocked');
  assert.equal(regressionReviewStatus('WITHIN_BUDGET', 'MET_FOR_RUN'), 'met');
  assert.equal(regressionReviewStatus('WITHIN_BUDGET', 'INCOMPLETE'), 'incomplete');
  assert.equal(regressionReviewStatus('INCOMPLETE', 'MET_FOR_RUN'), 'incomplete');
});

test('resource review retains individual breaches, unknowns and equality boundaries', () => {
  const row = (status, p95Ms, maxResource) => ({ status, p95Ms, maxResource });
  const assessResource = (...windows) => infrastructureReviewStatus({ latencyLimit: 500, resourceLimit: 7, windows });
  assert.equal(assessResource(), 'incomplete');
  assert.equal(assessResource(row('neither', 500, 7.000000000000001)), 'met');
  assert.equal(assessResource(row('unknown', null, null)), 'incomplete');
  assert.equal(assessResource(row('unknown', 501, null)), 'blocked');
  assert.equal(assessResource(row('unknown', null, 7.1)), 'blocked');
  assert.equal(assessResource(row('unknown', null, 7.000000000000001)), 'incomplete');
  for (const status of ['overlap', 'resource-only', 'latency-only']) assert.equal(assessResource(row(status, 600, 8), row('unknown', null, null)), 'blocked');
});
