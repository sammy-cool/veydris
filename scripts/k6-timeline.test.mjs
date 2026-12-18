import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseK6Timeline, MAX_K6_TIMELINE_BYTES } from '../src/lib/stress/k6Timeline.ts';

// Synthetic points using the official line-oriented format; not measured benchmarks.
const point = (metric, time, value, tags = null) => JSON.stringify({ type: 'Point', metric, data: { time, value, tags } });
const t = (seconds) => `2026-12-18T10:00:${String(seconds).padStart(2, '0')}.123456789Z`;
const log = (...lines) => lines.join('\n');

test('aggregates independent raw samples in UTC windows without retaining tags', () => {
  const result = parseK6Timeline(log(
    JSON.stringify({ type: 'Metric', metric: 'http_req_duration', data: { type: 'trend', contains: 'time' } }),
    point('http_req_duration', t(15), 800, { url: 'private.example', scenario: 'checkout' }),
    point('http_req_failed', t(1), 0), point('http_reqs', t(1), 1), point('http_req_duration', t(1), 200),
    point('http_req_failed', t(2), 1), point('http_reqs', t(2), 1), point('http_req_duration', t(2), 450),
    point('http_reqs', t(15), 1), point('http_req_failed', t(15), 0), point('dropped_iterations', t(15), 2),
    point('vus', t(59), 2), '',
  ), 10);
  assert.equal(result.firstSample, '2026-12-18T10:00:01.123Z');
  assert.equal(result.lastSample, '2026-12-18T10:00:15.123Z');
  assert.deepEqual(result.windows[0], { start: '2026-12-18T10:00:00.000Z', end: '2026-12-18T10:00:10.000Z', requests: 2, latencySamples: 2, p95Ms: 450, failureSamples: 2, failed: 1, failurePct: 50, droppedIterations: null });
  assert.equal(result.windows[1].p95Ms, 800);
  assert.equal(result.windows[1].droppedIterations, 2);
  assert.equal(result.windows[1].failurePct, 0);
  assert.equal(JSON.stringify(result).includes('private.example'), false);
});

test('preserves gaps and distinguishes unknown from measured zero', () => {
  const result = parseK6Timeline(log(point('http_reqs', t(1), 2), point('http_req_failed', t(21), 0), point('dropped_iterations', t(21), 0)), 10);
  assert.equal(result.windows.length, 3);
  assert.equal(result.windows[0].p95Ms, null);
  assert.equal(result.windows[0].failurePct, null);
  assert.equal(result.windows[1].requests, null);
  assert.equal(result.windows[1].latencySamples, 0);
  assert.equal(result.windows[2].requests, null);
  assert.equal(result.windows[2].failurePct, 0);
  assert.equal(result.windows[2].droppedIterations, 0);
});

test('calculates nearest-rank P95 from raw data, not an average', () => {
  const result = parseK6Timeline(log(...Array.from({ length: 20 }, (_, index) => point('http_req_duration', t(1), 20 - index))), 10);
  assert.equal(result.windows[0].p95Ms, 19);
  assert.equal(result.windows[0].latencySamples, 20);
});

test('honors timezone offsets and exact window boundaries', () => {
  const result = parseK6Timeline(log(point('http_reqs', '2026-12-18T15:30:09.999999999+05:30', 1), point('http_reqs', '2026-12-18T10:00:10Z', 1)), 10);
  assert.equal(result.windows.length, 2);
  assert.equal(result.windows[0].requests, 1);
  assert.equal(result.windows[1].requests, 1);
});

test('rejects malformed records and invalid selected values', () => {
  for (const value of ['{', '{}', JSON.stringify({ type: 'Point', metric: 'http_reqs', data: null }), point('http_reqs', t(1), 1.5), point('http_req_failed', t(1), 0.5), point('http_req_duration', t(1), -1), point('http_req_duration', t(1), '500'), point('http_reqs', '2026-12-18T10:00:00', 1)]) {
    assert.throws(() => parseK6Timeline(value, 10));
  }
  assert.throws(() => parseK6Timeline(log(point('http_reqs', t(1), Number.MAX_SAFE_INTEGER), point('http_reqs', t(1), 1)), 10), /integer range/);
});

test('bounds file size and span; refuses unsupported input instead of fabricating observations', () => {
  assert.throws(() => parseK6Timeline(' '.repeat(MAX_K6_TIMELINE_BYTES + 1), 60), /5 MiB/);
  assert.throws(() => parseK6Timeline(point('http_reqs', t(1), 1), 1), /supported window/);
  assert.throws(() => parseK6Timeline(point('vus', t(1), 2), 60), /No supported/);
  const long = log(point('http_reqs', t(1), 1), point('http_reqs', '2026-12-18T11:00:00Z', 1));
  assert.throws(() => parseK6Timeline(long, 10), /Too many time windows/);
  assert.equal(parseK6Timeline(long, 60).windows.length, 61);
});
