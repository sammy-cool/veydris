import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { scopedDashboardPath, matchesDashboardScope, isCurrentDashboardRequest, summarizeRecordedGates } from '../src/lib/dashboard/scope.ts';

const source = path => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');

test('scope is preserved across stats, exports and triage URLs', () => {
  assert.equal(scopedDashboardPath('/api/stats', 'ALL'), '/api/stats');
  assert.equal(scopedDashboardPath('/api/reports?format=html', 'target &/1'), '/api/reports?format=html&targetId=target%20%26%2F1');
  assert.equal(scopedDashboardPath('/dashboard/vulnerabilities?severity=HIGH', 't'), '/dashboard/vulnerabilities?severity=HIGH&targetId=t');
});
test('only the requested scope can supply dashboard records', () => {
  assert.equal(matchesDashboardScope({ scopedTarget: null }, 'ALL'), true);
  assert.equal(matchesDashboardScope({ scopedTarget: { id: 'a' } }, 'a'), true);
  for (const data of [null, {}, { scopedTarget: null }, { scopedTarget: { id: 'b' } }]) {
    assert.equal(matchesDashboardScope(data, 'a'), false);
  }
  assert.equal(matchesDashboardScope({ scopedTarget: { id: 'a' } }, 'ALL'), false);
});
test('superseded and aborted requests cannot publish results', () => {
  const old = new AbortController();
  assert.equal(isCurrentDashboardRequest(old.signal, 'a', 'b'), false);
  old.abort();
  assert.equal(isCurrentDashboardRequest(old.signal, 'a', 'a'), false);
  assert.equal(isCurrentDashboardRequest(new AbortController().signal, 'b', 'b'), true);
});
test('no recorded gate evidence means no numerical pass rate', () => {
  assert.deepEqual(summarizeRecordedGates(0, 0, 0), { status: 'NOT_CONFIGURED', passRate: null });
  assert.deepEqual(summarizeRecordedGates(2, 1, 0), { status: 'NOT_CONFIGURED', passRate: null });
  assert.deepEqual(summarizeRecordedGates(3, 1, 1), { status: 'FAILED', passRate: null });
  assert.deepEqual(summarizeRecordedGates(2, 1, 1), { status: 'FAILED', passRate: 50 });
  assert.deepEqual(summarizeRecordedGates(2, 2, 0), { status: 'PASSED', passRate: 100 });
});
test('dashboard wires scope into stats and export and clears records on scope change', () => {
  const page = source('src/app/dashboard/page.tsx');
  assert.match(page, /scopedDashboardPath\("\/api\/stats", activeScope\)/);
  assert.match(page, /scopedDashboardPath\("\/api\/reports\?format=html", exportScope\)/);
  assert.match(page, /scopeTargetRef\.current = nextScope;\s*setScopeTargetId\(nextScope\);\s*setStats\(null\);\s*setRecentScans\(\[\]\);/);
  assert.match(page, /exportScope !== scopeTargetRef\.current/);
  assert.match(page, /matchesDashboardScope\(statsData, activeScope\)/);
  assert.match(page, /isCurrentDashboardRequest\(controller\.signal, activeScope, scopeTargetRef\.current\)/);
  assert.match(source('src/app/api/stats/route.ts'), /qualityGatePassRate: gateSummary\.passRate/);
});
test('onboarding, navigation and role descriptions do not advertise paused network execution', () => {
  const onboarding = source('src/components/dashboard/OnboardingModal.tsx');
  assert.match(onboarding, /Live network assessments are paused/);
  assert.match(onboarding, /user\.workspaceId}_\$\{user\.email}/);
  assert.doesNotMatch(onboarding, /Execute real HTTP checks|<Link[^>]*>\s*<Button/);
  assert.doesNotMatch(source('src/config/rbac.ts'), /health-probe monitored targets|verify patches|run DAST/i);
  assert.doesNotMatch(source('src/components/dashboard/DefconThreatBanner.tsx'), /DEFCON [123]|Critical Emergency/);
});
