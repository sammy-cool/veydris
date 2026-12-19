import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { inspectSonarEvidence, pausedExternalOperation, MAX_SONAR_EVIDENCE_BYTES } from '../src/lib/sonar/externalEvidence.ts';

function sample() {
  return { project: { key: 'example-project', url: 'https://example.test' },
    status: 'SUCCESS', taskId: 'task-1', revision: 'revision-1', analysedAt: '2026-12-19T10:00:00+0530',
    serverUrl: 'https://example.test', properties: { private: 'not returned' },
    qualityGate: { status: 'OK', conditions: [{ metric: 'new_coverage', status: 'NO_VALUE', operator: 'LESS_THAN', errorThreshold: '80' }] } };
}
const inspect = value => inspectSonarEvidence(JSON.stringify(value));
const source = path => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');

test('retains reported values without inventing ratings or exposing properties', () => {
  const result = inspect(sample());
  assert.equal(result.authenticity, 'UNVERIFIED');
  assert.equal(result.revision, 'revision-1');
  assert.equal(result.reportedGate, 'OK');
  assert.equal(result.conditions[0].status, 'NO_VALUE');
  assert.equal(result.conditions[0].value, null);
  assert.equal(result.conditions[0].threshold, '80');
  assert.equal('securityRating' in result, false);
  assert.equal('properties' in result, false);
  assert.equal('serverUrl' in result, false);
});

test('empty conditions and missing optional revision/task remain unknown', () => {
  const payload = sample();
  delete payload.revision; delete payload.taskId;
  payload.status = 'FAILED'; payload.qualityGate = { status: 'NONE', conditions: [] };
  const result = inspect(payload);
  assert.equal(result.revision, null); assert.equal(result.taskId, null);
  assert.equal(result.taskStatus, 'FAILED'); assert.equal(result.reportedGate, 'NONE');
  assert.deepEqual(result.conditions, []);
});

test('preserves reported gate failure and raw numeric strings', () => {
  const payload = sample();
  payload.qualityGate = { status: 'ERROR', conditions: [{ metric: 'coverage', status: 'ERROR', value: '42.5', errorThreshold: '80' }] };
  const result = inspect(payload);
  assert.equal(result.reportedGate, 'ERROR'); assert.equal(result.conditions[0].value, '42.5');
});

test('rejects malformed or unsupported payloads, missing dates and conditions', () => {
  assert.throws(() => inspectSonarEvidence('{'));
  for (const invalid of [null, [], {}, { ...sample(), analysedAt: '2026-12-19' }, { ...sample(), project: {} }, { ...sample(), qualityGate: { status: 'PASS', conditions: [] } }, { ...sample(), qualityGate: { status: 'OK' } }]) {
    assert.throws(() => inspect(invalid));
  }
  const malformed = sample(); malformed.qualityGate.conditions = [{ metric: 'coverage', status: 'PASS' }];
  assert.throws(() => inspect(malformed));
});

test('bounds UTF-8 bytes, number of conditions and field lengths', () => {
  const oversized = sample(); oversized.properties = { data: 'é'.repeat(MAX_SONAR_EVIDENCE_BYTES / 2) };
  assert.throws(() => inspect(oversized), /256 KiB/);
  const many = sample(); many.qualityGate.conditions = Array.from({length:201}, () => sample().qualityGate.conditions[0]);
  assert.throws(() => inspect(many), /200/);
  const long = sample(); long.project.key = 'a'.repeat(513);
  assert.throws(() => inspect(long));
});

test('compatibility endpoints fail closed and local inspection does not call network', () => {
  for (const operation of ['sonar','subdomains']) {
    assert.equal(pausedExternalOperation(operation).available, false);
    assert.equal(pausedExternalOperation(operation).success, false);
  }
  for (const path of ['sonar/sync','sonar/webhook','targets/subdomains','settings/sonar']) {
    const route = source(`src/app/api/${path}/route.ts`);
    assert.match(route, /status: 409/);
    assert.doesNotMatch(route, /SonarQubeClient|enumerateSubdomains|validateSsrfTarget|req\.text\(|parseJsonBody|upsertSonarConfigAtomic|createSonarWebhookAnalysisRecord|decryptSecretAtRest/);
  }
  const ui = source('src/app/dashboard/code-analysis/page.tsx').split('function SonarEvidenceTab()')[1].split('function AuditInspectionModal(')[0];
  assert.match(ui, /inspectSonarEvidence\(text\)/);
  assert.doesNotMatch(ui, /fetch\(|localStorage|sessionStorage/);
  assert.doesNotMatch(source('src/app/dashboard/targets/page.tsx'), /fetch\("\/api\/targets\/subdomains/);
});
