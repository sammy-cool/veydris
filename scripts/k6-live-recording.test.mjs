import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, readFile, rm } from 'node:fs/promises';
import { appendFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { readLiveK6Snapshot, watchK6Recording, MAX_K6_TIMELINE_BYTES } from '../src/lib/stress/k6Timeline.ts';

const point = (metric, value, time = '2026-12-18T10:00:01Z') => JSON.stringify({ type: 'Point', metric, data: { time, value } });
const line = point('http_reqs', 1) + '\n';

test('waits for newline-terminated samples without decoding a partial UTF-8 tail', async () => {
  const partial = new Blob([line, new Uint8Array([0xe2, 0x82])]);
  const result = await readLiveK6Snapshot(partial, 10);
  assert.equal(result.timeline.windows[0].requests, 1);
  assert.equal(result.pendingBytes, 2);
  assert.equal(result.bytes, partial.size);
  const empty = await readLiveK6Snapshot(new Blob([point('http_reqs', 1)]), 10);
  assert.equal(empty.timeline, null);
  const complete = await readLiveK6Snapshot(new Blob([line, point('http_req_duration', 250), '\n']), 10);
  assert.equal(complete.timeline.windows[0].p95Ms, 250);
  assert.equal(complete.pendingBytes, 0);
});

test('waits for supported samples in a valid metadata-only or empty recording', async () => {
  const metadata = JSON.stringify({ type: 'Metric', metric: 'http_reqs', data: { type: 'counter' } });
  assert.equal((await readLiveK6Snapshot(new Blob([metadata, '\n']), 60)).timeline, null);
  assert.equal((await readLiveK6Snapshot(new Blob(), 60)).timeline, null);
});

test('rejects corrupt complete records and bounds input before reading', async () => {
  await assert.rejects(readLiveK6Snapshot(new Blob([line, '{\n']), 10), /Invalid JSON/);
  await assert.rejects(readLiveK6Snapshot(new Blob([new Uint8Array([0xff, 10])]), 10));
  await assert.rejects(readLiveK6Snapshot({ size: MAX_K6_TIMELINE_BYTES + 1, arrayBuffer() { assert.fail('must reject before read'); } }, 10), /5 MiB/);
});

test('watches an actual growing temporary recording without double-counting; stops on truncation', { timeout: 5000 }, async () => {
  const dir = await mkdtemp(join(tmpdir(), 'veydris-live-'));
  const path = join(dir, 'results.json');
  let stop = () => {};
  try {
    await writeFile(path, line);
    const source = { async getFile() { return new Blob([await readFile(path)]); } };
    const updates = [];
    await new Promise((resolve) => {
      stop = watchK6Recording(source, 10, (update) => {
        updates.push(update);
        if (updates.length === 1) appendFileSync(path, line);
        if (update.kind === 'snapshot' && update.snapshot.timeline.windows[0].requests === 2) writeFileSync(path, '');
        if (update.kind === 'stopped') resolve();
      }, 15);
    });
    assert.equal(updates[0].snapshot.timeline.windows[0].requests, 1);
    assert.ok(updates.some((item) => item.kind === 'snapshot' && item.snapshot.timeline.windows[0].requests === 2));
    assert.match(updates.at(-1).message, /shrank/);
  } finally { stop(); await rm(dir, { recursive: true, force: true }); }
});

test('cancellation discards an in-flight read without scheduling another', async () => {
  let release;
  let reads = 0;
  const updates = [];
  const source = { getFile() { reads += 1; return new Promise((resolve) => { release = resolve; }); } };
  const stop = watchK6Recording(source, 10, (update) => updates.push(update), 1);
  stop();
  release(new Blob([line]));
  await new Promise((resolve) => setTimeout(resolve, 20));
  assert.equal(reads, 1);
  assert.deepEqual(updates, []);
});

test('retries a concurrent-write read race but stops after the retry budget', { timeout: 3000 }, async () => {
  const updates = [];
  let stop = () => {};
  try {
    await new Promise((resolve) => {
      stop = watchK6Recording({ async getFile() { throw new DOMException('changed', 'NotReadableError'); } }, 10, (update) => {
        updates.push(update.kind);
        if (update.kind === 'stopped') resolve();
      }, 1);
    });
    assert.deepEqual(updates, ['retry', 'retry', 'retry', 'stopped']);
  } finally { stop(); }
});

test('successful read after a race resets retries; terminal access errors do not retry', { timeout: 3000 }, async () => {
  const updates = [];
  let calls = 0;
  let stop = () => {};
  try {
    await new Promise((resolve) => {
      stop = watchK6Recording({ async getFile() {
        calls += 1;
        if (calls === 2) return new Blob([line]);
        if (calls === 4) throw new DOMException('private path', 'NotAllowedError');
        throw new DOMException('changed', 'NotReadableError');
      } }, 10, (update) => {
        updates.push(update);
        if (update.kind === 'stopped') resolve();
      }, 1);
    });
    assert.deepEqual(updates.map((item) => item.kind), ['retry', 'snapshot', 'retry', 'stopped']);
    assert.equal(JSON.stringify(updates).includes('private path'), false);
  } finally { stop(); }
});
