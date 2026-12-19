import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createNotificationRefresh, loadNotificationSnapshot } from '../src/lib/dashboard/notifications.ts';
import { safeErrorReference } from '../src/lib/dashboard/errorReference.ts';

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const eventually = async predicate => {
  const deadline = Date.now() + 2000;
  while (!predicate() && Date.now() < deadline) await sleep(5);
  assert.ok(predicate(), 'expected state was not reached');
};
const empty = { findings: [], scans: [] };
const finding = { id: 'f', title: 'Recorded issue', severity: 'HIGH', status: 'OPEN', targetName: 'Example' };
const scan = { id: 's', status: 'SIMULATED', findingsCount: 0, targetName: 'Example' };
const source = path => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');

function responses(findings, scans) {
  return async path => Response.json(path.includes('vulnerabilities') ? findings : scans);
}

test('notification reads only bounded record-list endpoints and preserves simulation status', async () => {
  const paths = [];
  const controller = new AbortController();
  const snapshot = await loadNotificationSnapshot(controller.signal, async (path, options) => {
    paths.push(path);
    assert.equal(options.signal, controller.signal);
    assert.equal(options.cache, 'no-store');
    return responses([finding], [scan])(path);
  });
  assert.deepEqual(paths, ['/api/vulnerabilities?status=OPEN&limit=4', '/api/scans?limit=3']);
  assert.equal(snapshot.findings[0].title, finding.title);
  assert.equal(snapshot.scans[0].status, 'SIMULATED');
  assert.deepEqual(await loadNotificationSnapshot(controller.signal, responses([], [])), empty);
});

test('failed, malformed, oversized or wrongly scoped list states cannot appear empty', async () => {
  const signal = new AbortController().signal;
  await assert.rejects(loadNotificationSnapshot(signal, async () => new Response('', { status: 503 })));
  for (const [findings, scans] of [[{}, []], [[{ ...finding, status: 'RESOLVED' }], []], [Array(5).fill(finding), []], [[], [{ ...scan, findingsCount: -1 }]], [[], Array(4).fill(scan)]]) {
    await assert.rejects(loadNotificationSnapshot(signal, responses(findings, scans)));
  }
  await assert.rejects(loadNotificationSnapshot(signal, async () => new Response('not json')));
});

test('aborted requests do not publish late records', async () => {
  const controller = new AbortController();
  let resolveBody;
  const body = new Promise(resolve => { resolveBody = resolve; });
  const result = loadNotificationSnapshot(controller.signal, async () => ({ ok: true, json: () => body }));
  controller.abort();
  resolveBody([]);
  await assert.rejects(result, { name: 'AbortError' });
});

test('event bursts coalesce to one trailing refresh without overlapping request pairs', async () => {
  let calls = 0;
  let active = 0;
  let maximum = 0;
  const resolves = [];
  const states = [];
  const refresh = createNotificationRefresh(state => states.push(state), async () => {
    calls += 1;
    active += 1;
    maximum = Math.max(maximum, active);
    await new Promise(resolve => resolves.push(resolve));
    active -= 1;
    return empty;
  }, 5, 1000);
  try {
    for (let i = 0; i < 20; i++) refresh.refresh();
    await sleep(20);
    assert.equal(calls, 1);
    resolves[0]();
    await eventually(() => calls === 2);
    resolves[1]();
    await eventually(() => states.filter(s => s.status === 'ready').length === 2);
    await sleep(20);
    assert.equal(calls, 2);
    assert.equal(maximum, 1);
  } finally {
    refresh.stop();
    for (const resolve of resolves) resolve();
  }
});

test('failure replaces a previously ready state and deadline aborts the active request', async () => {
  const states = [];
  let calls = 0;
  const refresh = createNotificationRefresh(state => states.push(state), async signal => {
    if (++calls === 1) return empty;
    return new Promise((_, reject) => signal.addEventListener('abort', () => reject(signal.reason), { once: true }));
  }, 5, 20);
  try {
    await eventually(() => states.at(-1)?.status === 'ready');
    refresh.refresh();
    await eventually(() => states.at(-1)?.status === 'unavailable');
    assert.equal(calls, 2);
  } finally { refresh.stop(); }
});

test('closing a panel aborts in-flight work and discards queued and late results', async () => {
  const states = [];
  let calls = 0;
  let signal;
  let resolve;
  const refresh = createNotificationRefresh(state => states.push(state), async requestSignal => {
    calls++;
    signal = requestSignal;
    return new Promise(done => { resolve = done; });
  }, 5, 1000);
  refresh.refresh();
  refresh.stop();
  assert.equal(signal.aborted, true);
  resolve(empty);
  await sleep(30);
  assert.equal(calls, 1);
  assert.deepEqual(states, [{ status: 'loading' }]);
});

test('only bounded numeric framework references are exposed by error boundaries', () => {
  assert.equal(safeErrorReference('123456789'), '123456789');
  for (const value of [undefined, 42, '', '123\n', 'secret=abc', '1'.repeat(21)]) assert.equal(safeErrorReference(value), null);
  for (const path of ['src/app/error.tsx', 'src/app/global-error.tsx', 'src/app/dashboard/error.tsx']) {
    const text = source(path);
    assert.match(text, /safeErrorReference\(error\.digest\)/);
    assert.doesNotMatch(text, /error\.message|console\.error\([^\n]*, error\)/);
  }
});

test('shell declares paused network capability and cleans up mobile and notification lifecycle', () => {
  const header = source('src/components/layout/TopHeader.tsx');
  assert.doesNotMatch(header, /\/api\/stats|Live Scan Feed|openVulnCount/);
  assert.match(header, /refresh\.stop\(\);\s*unsubscribe\(\)/);
  assert.match(header, /veydris:session-updated/);
  assert.match(header, /Workspace records are unavailable/);
  assert.match(header, /aria-expanded=\{isMobileOpen\}/);
  const shell = source('src/components/layout/DashboardShell.tsx');
  assert.match(shell, /matchMedia\("\(min-width: 768px\)"\)/);
  assert.match(shell, /inert=\{isMobileOpen\}/);
  assert.match(shell, /removeEventListener\("change", closeOnDesktop\)/);
  const sidebar = source('src/components/layout/Sidebar.tsx');
  assert.match(sidebar, /Live network scanning/);
  assert.match(sidebar, /Paused/);
  assert.doesNotMatch(sidebar, /DAST Engine|Continuous heuristics enabled/);
  assert.match(source('src/app/dashboard/loading.tsx'), /role="status" aria-label="Loading dashboard"/);
});
