import test from 'node:test';
import assert from 'node:assert/strict';
import { scanEvidenceMode, simulationCompletionData, scanResultEvidence, labelScanStreamEvent, scanOutputLogs } from '../src/lib/scanner/scanEvidence.ts';
import { readScanStream } from '../src/components/scans/readScanStream.ts';

test('simulation history has a distinct terminal state and no persisted findings', () => {
  const result = simulationCompletionData(3, ['Sample observation']);
  assert.equal(result.status, 'SIMULATED');
  assert.equal(result.findingsCount, 0);
  assert.equal(result.durationSec, 3);
  assert.ok(result.completedAt instanceof Date);
  assert.ok(JSON.parse(result.logs).every(line => line.startsWith('[Simulation]')));
  assert.deepEqual(Object.keys(result).sort(), ['completedAt','durationSec','findingsCount','logs','status']);
});
test('sample findings and score cannot be presented as measured output', () => {
  const samples = [{ title: 'Sample' }];
  assert.deepEqual(scanResultEvidence(true, samples, 100), {
    evidenceMode: 'SIMULATED', findings: [], sampleFindings: samples, newSecurityScore: null,
  });
});
test('network run remains separate without claiming verified provenance', () => {
  const findings = [{ title: 'Observation' }];
  assert.deepEqual(scanResultEvidence(false, findings, 0), {
    evidenceMode: 'NETWORK_RUN', findings, sampleFindings: [], newSecurityScore: 0,
  });
});
test('missing or malformed evidence mode fails closed', () => {
  for (const mode of [undefined, null, 'false', 0, {}]) {
    assert.throws(() => scanEvidenceMode(mode), /Explicit scan evidence mode/);
  }
});
test('stream accepts an explicitly simulated terminal job, not an unfinished job', async () => {
  function body(status) {
    const data = new TextEncoder().encode(`data: ${JSON.stringify({ type: 'COMPLETE', scanJob: { id: 'fixture', status } })}\n\n`);
    return new ReadableStream({ start(controller) { controller.enqueue(data); controller.close(); } });
  }
  const events = [];
  await readScanStream(body('SIMULATED'), event => events.push(event));
  assert.equal(events[0].scanJob.status, 'SIMULATED');
  await assert.rejects(readScanStream(body('RUNNING'), () => {}), /did not confirm/);
});

test('simulation stream events and failure logs are visibly labelled', () => {
  const event = { type: 'LOG', message: 'Sample log' };
  assert.deepEqual(labelScanStreamEvent(true, event), { ...event, message: '[Simulation] Sample log', evidenceMode: 'SIMULATED' });
  assert.equal(labelScanStreamEvent(false, event).message, event.message);
  assert.equal(labelScanStreamEvent(true, { type: 'FINDING' }).evidenceMode, 'SIMULATED');
  assert.ok(scanOutputLogs(true, ['failed']).every(line => line.startsWith('[Simulation]')));
  assert.deepEqual(scanOutputLogs(false, ['failed']), ['failed']);
});
