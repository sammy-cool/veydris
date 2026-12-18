import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseK6Timeline } from '../src/lib/stress/k6Timeline.ts';
import { alignResourceEvidence, parseResourceSeries, validLimit, MAX_RESOURCE_BYTES } from '../src/lib/stress/infrastructureEvidence.ts';

// Synthetic fixtures matching the documented Prometheus matrix and k6 point formats.
const epoch = Date.parse('2026-12-18T10:00:00Z') / 1000;
const series = (values) => ({ metric: { instance: 'private.example' }, values: values.map(([time, value]) => [epoch + time, value]) });
const response = (values, extra = {}) => JSON.stringify({ status: 'success', data: { resultType: 'matrix', result: [series(values)] }, ...extra });
const point = (time, value) => JSON.stringify({ type: 'Point', metric: 'http_req_duration', data: { time: new Date((epoch + time) * 1000).toISOString(), value } });
const timeline = () => parseK6Timeline([point(1, 800), point(11, 200), point(21, 900), point(31, 100), point(51, 500)].join('\n'), 10);

test('imports one scoped series, converts ratios and seconds and discards private labels', () => {
  const result = parseResourceSeries(response([[1, '0.95'], [2, '0'], [3, '1e-1']]), 'cpu');
  assert.deepEqual(result.samples.map((s) => s.sourceValue), [0.95, 0, 0.1]);
  assert.equal(result.samples[0].timeMs, (epoch + 1) * 1000);
  assert.doesNotMatch(JSON.stringify(result), /private\.example/);
  assert.equal(alignResourceEvidence(timeline(), parseResourceSeries(response([[1, '0.125']]), 'databaseLatency'), 500, 125).windows[0].maxResource, 125);
  assert.equal(alignResourceEvidence(timeline(), parseResourceSeries(response([[1, '1']]), 'memory'), 500, 100).windows[0].maxResource, 100);
  assert.equal(alignResourceEvidence(timeline(), parseResourceSeries(response([[1, '0.5']]), 'pool'), 500, 50).windows[0].maxResource, 50);
});

test('aligns observed timestamps and distinguishes overlap, individual breaches, equality and unknown', () => {
  const input = parseResourceSeries(response([[0, '1'], [1, '0.9'], [5, '0.95'], [10, '0.9'], [21, '0.2'], [31, '0'], [41, '0.9'], [51, '0.8'], [52, '1']]), 'cpu');
  const result = alignResourceEvidence(timeline(), input, 500, 80);
  assert.equal(result.excludedSamples, 2);
  assert.deepEqual(result.windows.map((w) => w.status), ['overlap', 'resource-only', 'latency-only', 'neither', 'unknown', 'neither']);
  assert.equal(result.windows[0].maxResource, 95);
  assert.equal(result.windows[0].resourceSamples, 2);
  assert.equal(result.windows[3].maxResource, 0);
  assert.equal(result.windows[4].p95Ms, null);
});

test('does not interpolate absent data or count out-of-range samples', () => {
  const result = alignResourceEvidence(timeline(), parseResourceSeries(response([[-1, '1'], [59, '1']]), 'cpu'), 500, 80);
  assert.equal(result.excludedSamples, 2);
  assert.ok(result.windows.every((w) => w.status === 'unknown' && w.maxResource === null && w.resourceSamples === 0));
});

test('rejects malformed responses, ambiguous series, native histograms and query annotations', () => {
  for (const invalid of ['{}', '{', response([[1, '0.5']], { status: 'error' }), response([[1, '0.5']], { warnings: ['partial result'] }), response([[1, '0.5']], { infos: ['annotation'] }), JSON.stringify({ status: 'success', data: { resultType: 'vector', result: [] } }), JSON.stringify({ status: 'success', data: { resultType: 'matrix', result: [series([[1, '0.5']]), series([[1, '0.6']])] } }), response([]), JSON.stringify({ status: 'success', data: { resultType: 'matrix', result: [{ ...series([[1, '0.5']]), histograms: [] }] } })]) {
    assert.throws(() => parseResourceSeries(invalid, 'cpu'));
  }
});

test('rejects invalid units, nonfinite samples, wrong types and duplicate or unordered timestamps', () => {
  for (const values of [[[1, 'NaN']], [[1, '+Inf']], [[1, '1.01']], [[1, '-0.1']], [[1, '0x1']], [[1, ' ']], [[1, 0.5]], [[1, '0.1'], [1, '0.2']], [[2, '0.1'], [1, '0.2']]]) {
    assert.throws(() => parseResourceSeries(response(values), 'cpu'));
  }
  assert.throws(() => parseResourceSeries(response([[1, '1e308']]), 'databaseLatency'));
  assert.throws(() => parseResourceSeries(response([[1e20, '0.5']]), 'cpu'));
});

test('bounds imports and validates observation limits without rounding', () => {
  assert.throws(() => parseResourceSeries(' '.repeat(MAX_RESOURCE_BYTES + 1), 'cpu'), /1 MiB/);
  const input = parseResourceSeries(response([[1, '0.80001']]), 'cpu');
  assert.equal(alignResourceEvidence(timeline(), input, 500, 80).windows[0].status, 'overlap');
  assert.equal(alignResourceEvidence(timeline(), parseResourceSeries(response([[1, '0.07']]), 'cpu'), 500, 7).windows[0].status, 'latency-only');
  for (const limit of [NaN, Infinity, -1, 101]) assert.equal(validLimit(limit, 'cpu'), false);
  assert.equal(validLimit(101, 'databaseLatency'), true);
  assert.throws(() => alignResourceEvidence(timeline(), input, 0, 80), /limits/);
  assert.throws(() => alignResourceEvidence(timeline(), input, 500, 101), /limits/);
});
