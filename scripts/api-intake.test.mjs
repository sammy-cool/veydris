import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { readBoundedJsonObject, DEFAULT_JSON_BYTES, SOURCE_JSON_BYTES, MANIFEST_JSON_BYTES } from '../src/lib/api/boundedJson.ts';
import { markdownText, prEvidenceContext, localSecurityGate } from '../src/lib/sonar/prReviewEvidence.ts';
const request = (body, headers = {}, signal) => new Request('https://example.invalid/api', { method: 'POST', body, headers, signal, duplex: 'half' });
const source = (path) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');

test('JSON objects remain compatible with existing clients including text/plain', async () => {
  assert.deepEqual(await readBoundedJsonObject(request('{"a":1}')), { a: 1 });
  assert.deepEqual(await readBoundedJsonObject(request('{"a":1}', {'content-type':'application/json'})), { a: 1 });
  for (const value of ['null','[]','1','"text"','{']) await assert.rejects(readBoundedJsonObject(request(value)), {status:400});
});
test('UTF-8 byte limits include split multibyte chunks and exact boundary', async () => {
  const bytes = new TextEncoder().encode('{"a":"\u20ac"}');
  const stream = new ReadableStream({start(c) { c.enqueue(bytes.slice(0,7)); c.enqueue(bytes.slice(7)); c.close(); }});
  assert.deepEqual(await readBoundedJsonObject(request(stream), bytes.length), {a:'\u20ac'});
  await assert.rejects(readBoundedJsonObject(request(bytes), bytes.length-1), {status:413});
  await assert.rejects(readBoundedJsonObject(request(new Uint8Array([0xff]))), {status:400});
});
test('declared and streamed sizes independently enforced', async () => {
  await assert.rejects(readBoundedJsonObject(request('{}', {'content-length':'11'}), 10), {status:413});
  let cancelled = false;
  const stream = new ReadableStream({start(c) { c.enqueue(new Uint8Array(11)); }, cancel() { cancelled = true; }});
  await assert.rejects(readBoundedJsonObject(request(stream, {'content-length':'1'}), 10), {status:413});
  assert.equal(cancelled,true); assert.equal(stream.locked,false);
});
test('stalled and aborted streams stop without waiting for cancellation completion', async () => {
  let cancelled = false;
  const stream = new ReadableStream({cancel() { cancelled=true; return new Promise(()=>{}); }});
  const timer=setTimeout(()=>{},1000);
  try { await assert.rejects(readBoundedJsonObject(request(stream), 10, 20), {status:408}); }
  finally { clearTimeout(timer); }
  assert.equal(cancelled,true); assert.equal(stream.locked,false);
  const controller=new AbortController(); const pending=new ReadableStream();
  const read=readBoundedJsonObject(request(pending,{},controller.signal)); controller.abort();
  await assert.rejects(read,{status:408}); assert.equal(pending.locked,false);
});
test('limits cannot be disabled or expanded beyond the explicit budget', async () => {
  assert.equal(DEFAULT_JSON_BYTES,1048576); assert.equal(SOURCE_JSON_BYTES,4194304); assert.equal(MANIFEST_JSON_BYTES,5242880);
  for (const n of [0,-1,Infinity,NaN,MANIFEST_JSON_BYTES+1]) await assert.rejects(readBoundedJsonObject(request('{}'),n),RangeError);
  await assert.rejects(readBoundedJsonObject(request('{}'),10,0),RangeError);
});
test('PR metadata stays unknown when omitted and never grants approval', () => {
  assert.deepEqual(prEvidenceContext(), {repo:null,pullRequest:null,commitSha:null,evidenceBasis:'CALLER_SUPPLIED_FILES',repositoryVerified:false,releaseApproved:false});
  assert.equal(prEvidenceContext('owner/repo',42,'abc').commitSha,'abc');
  assert.equal(localSecurityGate(0,0,0),'PASSED');
  for (const counts of [[1,0,0],[0,1,0],[0,0,1]]) assert.equal(localSecurityGate(...counts),'FAILED');
});
test('Markdown table data is encoded rather than interpreted as raw syntax', () => {
  const input='a|b\n<script> @team [x](https://example.invalid) `code` &';
  const escaped=markdownText(input);
  assert.ok(!/[|\n<>@\[\]()`]/.test(escaped));
  assert.match(escaped,/&#124;/); assert.match(escaped,/&#38;/);
  assert.equal(markdownText('src/main.ts'),'src/main.ts');
});
test('shared parser, source exceptions and target deletion use bounded intake', () => {
  assert.match(source('src/lib/api/apiResponse.ts'),/readBoundedJsonObject\(req, maxBytes\)/);
  for (const path of ['github/pr-check','code-analysis','code-analysis/batch','remediation/github-pr']) assert.match(source(`src/app/api/${path}/route.ts`),/req, undefined, SOURCE_JSON_BYTES/);
  assert.match(source('src/app/api/supply-chain/route.ts'),/req, undefined, MANIFEST_JSON_BYTES/);
  assert.doesNotMatch(source('src/app/api/targets/route.ts'),/req\.json\(/);
  const pr=source('src/app/api/github/pr-check/route.ts');
  assert.match(pr,/\.\.\.context/); assert.match(pr,/markdownText\(i\.filename\)/);
  assert.doesNotMatch(pr,/Sonar Quality Gate:|Zero Security Defects Detected/);
});
test('a continuous empty-chunk source cannot starve the read deadline', async () => {
  const stream = new ReadableStream({pull(c){ c.enqueue(new Uint8Array(0)); }});
  await assert.rejects(readBoundedJsonObject(request(stream),10,20),{status:408});
  assert.equal(stream.locked,false);
});
