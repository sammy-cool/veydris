import test from 'node:test';
import assert from 'node:assert/strict';
import { fingerprintAnalysis, serializeHistoryIssues, inspectHistoryIssues, MAX_HISTORY_ISSUES, MAX_HISTORY_JSON_CHARS } from '../src/lib/sonar/analysisEvidence.ts';
import { matchesAnalysisContext, validAnalysisScope, validHistoryEnvelope } from '../src/lib/sonar/analysisContext.ts';

const input = { path: 'src/example.ts', content: 'const n = 1;', language: 'typescript' };
const issue = { ruleId: 'S1', title: 'Example finding', category: 'BUG', severity: 'MAJOR', line: 4, snippet: 'private-source-example', message: 'private-diagnostic-example', remediation: 'Review the rule match.' };

test('fingerprint identifies exact ordered supplied inputs without asserting repository identity', () => {
  const first = fingerprintAnalysis([input]);
  assert.match(first.sha256, /^[a-f0-9]{64}$/);
  assert.deepEqual(first, fingerprintAnalysis([{ ...input }]));
  assert.equal(first.repositoryVerified, false);
  assert.equal(first.releaseApproved, false);
  assert.notEqual(first.sha256, fingerprintAnalysis([{ ...input, content: 'const n = 2;' }]).sha256);
  assert.notEqual(first.sha256, fingerprintAnalysis([{ ...input, path: 'other.ts' }]).sha256);
  assert.notEqual(first.sha256, fingerprintAnalysis([{ ...input, language: 'javascript' }]).sha256);
  const second = { ...input, path: 'other.ts' };
  assert.notEqual(fingerprintAnalysis([input, second]).sha256, fingerprintAnalysis([second, input]).sha256);
});
test('new history stores metadata without raw snippets, diagnostic messages or arbitrary extra fields', () => {
  const raw = serializeHistoryIssues([{ ...issue, extra: 'private-extra-example' }]);
  assert.equal(raw.includes('private-'), false);
  assert.deepEqual(JSON.parse(raw), [{ ruleId: 'S1', title: 'Example finding', category: 'BUG', severity: 'MAJOR', line: 4, remediation: 'Review the rule match.' }]);
});
test('history serialization is bounded and rejects malformed issue entries', () => {
  const raw = serializeHistoryIssues(Array.from({ length: MAX_HISTORY_ISSUES + 1 }, () => issue));
  assert.equal(JSON.parse(raw).length, MAX_HISTORY_ISSUES);
  assert.deepEqual(JSON.parse(serializeHistoryIssues([null, 1, {}, { ...issue, line: -1, column: 0 }])), [{ ruleId: 'S1', title: 'Example finding', category: 'BUG', severity: 'MAJOR', remediation: 'Review the rule match.' }]);
});
test('legacy history suppresses raw snippets and reports invalid or truncated details', () => {
  assert.equal(inspectHistoryIssues(JSON.stringify([issue])).issuesJson.includes('private-'), false);
  for (const raw of ['{', '{}', 'x'.repeat(MAX_HISTORY_JSON_CHARS + 1)]) {
    assert.deepEqual(inspectHistoryIssues(raw), { issuesJson: null, detailsAvailable: false });
  }
  assert.equal(inspectHistoryIssues(JSON.stringify([issue, null])).detailsAvailable, false);
  assert.equal(inspectHistoryIssues(JSON.stringify(Array.from({ length: MAX_HISTORY_ISSUES + 1 }, () => issue))).detailsAvailable, false);
});
test('single and batch results require matching source and scope', () => {
  assert.equal(matchesAnalysisContext(['source', 'file', 'ts', 'target'], ['source', 'file', 'ts', 'target']), true);
  assert.equal(matchesAnalysisContext(['source', 'file', 'ts', 'target'], ['changed', 'file', 'ts', 'target']), false);
  assert.equal(matchesAnalysisContext(['source', 'file', 'ts', 'target'], ['source', 'file', 'ts', 'other']), false);
  const files = [input];
  assert.equal(matchesAnalysisContext([files, 'project'], [files, 'project']), true);
  assert.equal(matchesAnalysisContext([files, 'project'], [[...files], 'project']), false);
});
test('history envelope rejects unexpected workspace, target, malformed records and excessive results', () => {
  const record = { id: 'a', workspaceId: 'w', targetId: 't', fileName: 'a.ts', analyzedAt: '2026-01-01', issuesJson: '[]', detailsAvailable: true };
  const result = { workspaceId: 'w', targetId: 't', truncated: false, analyses: [record] };
  assert.equal(validHistoryEnvelope(result, 'w', 't'), true);
  assert.equal(validHistoryEnvelope(result, 'other', 't'), false);
  assert.equal(validHistoryEnvelope(result, 'w', null), false);
  assert.equal(validHistoryEnvelope({ ...result, analyses: [{ ...record, workspaceId: 'other' }] }, 'w', 't'), false);
  assert.equal(validHistoryEnvelope({ ...result, analyses: [null] }, 'w', 't'), false);
  assert.equal(validHistoryEnvelope({ ...result, analyses: Array(21).fill(record) }, 'w', 't'), false);
  assert.equal(validAnalysisScope({ workspaceId: 'w', targetId: null }, 'w', null), true);
});
