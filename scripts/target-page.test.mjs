import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createTargetActionLock, loadTargetPage, parseTargetPage, targetPageQuery } from '../src/lib/dashboard/targetPage.ts';

const item = { id: 'target-1', workspaceId: 'workspace-1', name: 'Fixture', url: 'https://example.test', environment: 'staging', securityScore: 0, sslStatus: 'Unassessed', lastScannedAt: null, createdAt: '2026-01-01T00:00:00Z', _count: { vulnerabilities: 0, scanJobs: 0, codeAnalyses: 0 } };
const response = (items = [item], page = 1, total = 51) => ({ items, page, total, limit: 50, totalPages: Math.ceil(total / 50) });

test('requests a bounded explicit inventory page', () => {
  assert.equal(targetPageQuery(2), '/api/targets?format=paginated&limit=50&page=2');
  for (const page of [0, -1, 1.5, Infinity, 1001]) assert.throws(() => targetPageQuery(page));
});
test('preserves workspace total separately from returned records', () => {
  const result = parseTargetPage(response(), 1, 'workspace-1');
  assert.equal(result.total, 51);
  assert.equal(result.items.length, 1);
  assert.equal(result.items[0].securityScore, 0);
});
test('rejects wrong workspace and missing workspace records', () => {
  for (const workspaceId of ['other', undefined]) assert.throws(() => parseTargetPage(response([{ ...item, workspaceId }]), 1, 'workspace-1'));
  assert.throws(() => parseTargetPage(response(), 1, ''));
});
test('rejects malformed, duplicate and mismatched page responses', () => {
  for (const payload of [{}, [], response([item, item]), { ...response(), page: 2 }, { ...response(), totalPages: 1 }, { ...response(), total: -1 }, response([{ ...item, _count: undefined }]), response([{ ...item, securityScore: 101 }]), response([{ ...item, createdAt: 'invalid' }])]) {
    assert.throws(() => parseTargetPage(payload, 1, 'workspace-1'));
  }
});
test('valid empty page remains distinct from malformed response', () => {
  assert.deepEqual(parseTargetPage(response([], 1, 0), 1, 'workspace-1').items, []);
  assert.deepEqual(parseTargetPage(response([], 2, 1), 2, 'workspace-1').items, []);
});
test('loader rejects HTTP failure and propagates no-store and cancellation', async () => {
  const controller = new AbortController();
  await assert.rejects(loadTargetPage(1, 'workspace-1', controller.signal, async (url, options) => {
    assert.equal(url, targetPageQuery(1));
    assert.equal(options.cache, 'no-store');
    assert.equal(options.signal, controller.signal);
    return new Response('{}', { status: 503 });
  }), /503/);
  await assert.rejects(loadTargetPage(1, 'workspace-1', controller.signal, async () => {
    controller.abort();
    return Response.json(response());
  }), { name: 'AbortError' });
});
test('client lock excludes overlapping operations and can be released', () => {
  const lock = createTargetActionLock();
  assert.equal(lock.acquire(), true);
  assert.equal(lock.acquire(), false);
  lock.release();
  assert.equal(lock.acquire(), true);
});
test('inventory uses scope-bound records without inferred attack chains', () => {
  const page = readFileSync(new URL('../src/app/dashboard/targets/page.tsx', import.meta.url), 'utf8');
  assert.match(page, /loadTargetPage\(page, workspaceId, controller.signal\)/);
  assert.match(page, /mockMode: true/);
  assert.match(page, /audit logs are retained/);
  assert.match(page, /deleteConfirmed/);
  assert.doesNotMatch(page, /AttackPathGraph|\/api\/vulnerabilities\?limit=200/);
});
