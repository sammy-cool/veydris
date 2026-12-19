import { test } from 'node:test';
import assert from 'node:assert/strict';
import { registerHooks } from 'node:module';
import { readFileSync } from 'node:fs';
import { parseOsvBatch, queryOsvEvidence } from '../src/lib/scanner/osvEvidence.ts';
const components = [{name:'example',version:'1.2.3'}, {name:'example',version:'2.0.0'}];
const batch = {results:[{vulns:[{id:'GHSA-1234-abcd-5678',modified:'2026-01-01T00:00:00Z'}]},{}]};
const json = value => new Response(JSON.stringify(value));

test('OSV identifiers are version-bound and contain no invented severity or remediation', () => {
  const result = parseOsvBatch(batch, components, 2);
  assert.equal(result.status, 'RETURNED');
  assert.deepEqual(result.references, [{packageName:'example',version:'1.2.3',advisoryId:'GHSA-1234-abcd-5678'}]);
  assert.equal(result.queriedComponents,2);
});
test('sample and pagination limits are explicit, duplicate IDs are deduplicated per version', () => {
  const result = parseOsvBatch({results:[{vulns:[{id:'CVE-2020-1234'},{id:'CVE-2020-1234'}],next_page_token:'next'}, {vulns:[{id:'CVE-2020-1234'}]}]},components,3);
  assert.equal(result.status,'PARTIAL');
  assert.equal(result.references.length,2);
  assert.equal(parseOsvBatch(batch,components,3).status,'PARTIAL');
});
test('malformed responses, misaligned results and invalid identifiers fail closed', () => {
  for (const value of [null,{}, {results:[]},{results:[null,{}]}, {results:[{vulns:null},{}]}, {results:[{vulns:[{id:'https://example.invalid'}]},{}]}, {results:[{next_page_token:42},{}]}]) {
    assert.throws(()=>parseOsvBatch(value,components,2));
  }
});
test('explicit lookup sends only bounded package metadata to fixed provider and disables redirects', async t => {
  const spy=t.mock.method(globalThis,'fetch',async (url,options)=>{
    assert.equal(url,'https://api.osv.dev/v1/querybatch');
    assert.equal(options.redirect,'error'); assert.equal(options.credentials,'omit');
    const body=JSON.parse(options.body);
    assert.equal(body.queries.length,80);
    assert.deepEqual(body.queries[0],{package:{name:'pkg-0',ecosystem:'npm'},version:'1.0.0'});
    return json({results:body.queries.map(()=>({}))});
  });
  const input=Array.from({length:82},(_,i)=>({name:`pkg-${i}`,version:'1.0.0',secret:'not sent'}));
  const result=await queryOsvEvidence(input,'npm');
  assert.equal(result.status,'PARTIAL'); assert.equal(result.queriedComponents,80); assert.equal(spy.mock.callCount(),1);
});
test('transport, malformed payload and oversized responses are unavailable, not empty success', async t => {
  const spy=t.mock.method(globalThis,'fetch',async ()=>json({results:[]}));
  assert.equal((await queryOsvEvidence(components,'npm')).status,'UNAVAILABLE');
  spy.mock.mockImplementation(async()=>new Response('x'.repeat(1024*1024+1)));
  assert.equal((await queryOsvEvidence(components,'npm')).status,'UNAVAILABLE');
  spy.mock.mockImplementation(async()=>{throw new Error('network');});
  assert.equal((await queryOsvEvidence(components,'npm')).status,'UNAVAILABLE');
});
test('empty or nonqueryable inputs never initiate a provider request', async t => {
  const spy=t.mock.method(globalThis,'fetch',async()=>{throw new Error('unexpected');});
  assert.equal((await queryOsvEvidence([],'npm')).status,'NO_COMPONENTS');
  assert.equal((await queryOsvEvidence([{name:'invalid name',version:'1.0.0'}],'npm')).status,'UNAVAILABLE');
  assert.equal(spy.mock.callCount(),0);
});
test('process-local lookup capacity rejects excess concurrent requests and releases slots', async t => {
  const pending=[];
  const spy=t.mock.method(globalThis,'fetch',()=>new Promise(resolve=>pending.push(resolve)));
  const one=queryOsvEvidence(components,'npm'); const two=queryOsvEvidence(components,'npm');
  assert.equal((await queryOsvEvidence(components,'npm')).status,'UNAVAILABLE');
  pending.forEach(resolve=>resolve(json(batch)));
  assert.equal((await one).status,'RETURNED'); assert.equal((await two).status,'RETURNED');
  spy.mock.mockImplementation(async()=>json(batch));
  assert.equal((await queryOsvEvidence(components,'npm')).status,'RETURNED');
});
test('actual supply-chain engine separates OSV references from offline findings and SBOM ratings', async t => {
  const hooks=registerHooks({resolve(specifier,context,nextResolve){
    if (specifier==='./cisaKevCatalog' || specifier==='./osvEvidence') return nextResolve(new URL(`../src/lib/scanner/${specifier.slice(2)}.ts`,import.meta.url).href,context);
    return nextResolve(specifier,context);
  }});
  try {
    const {auditSupplyChain}=await import('../src/lib/scanner/sbomSupplyChainEngine.ts');
    const spy=t.mock.method(globalThis,'fetch',async()=>json({results:[{vulns:[{id:'GHSA-1234-abcd-5678'}]}]}));
    const result=await auditSupplyChain({manifestJson:{dependencies:{example:'1.2.3'}},liveOsvLookup:true});
    assert.equal(result.osvEvidence.references.length,1);
    assert.equal(result.summary.owaspA06Status,'NOT_ASSESSED');
    assert.deepEqual(result.vulnerabilities,[]); assert.deepEqual(result.cyclonedxSbom.vulnerabilities,[]);
    assert.equal(spy.mock.callCount(),1);
    const offline=await auditSupplyChain({manifestJson:{dependencies:{example:'1.2.3'}}});
    assert.equal(offline.osvEvidence.status,'NOT_REQUESTED'); assert.equal(spy.mock.callCount(),1);
    const multi=await auditSupplyChain({manifestJson:{},lockfileJson:{packages:{'node_modules/lodash':{version:'4.17.18'},'node_modules/a/node_modules/lodash':{version:'4.17.19'}}}});
    assert.equal(multi.vulnerabilities.filter(v=>v.packageName==='lodash').length,2);
  } finally { hooks.deregister(); }
});
test('workspace read never requests OSV, reviewed custom input is used for promotion', () => {
  const route=readFileSync(new URL('../src/app/api/supply-chain/route.ts',import.meta.url),'utf8');
  const ui=readFileSync(new URL('../src/app/dashboard/supply-chain/page.tsx',import.meta.url),'utf8');
  assert.match(route,/auditWorkspaceDependencies\(process.cwd\(\), false\)/);
  assert.match(ui,/\.\.\.reviewedPayload/); assert.doesNotMatch(ui,/\.\.\.buildAuditPayload\(\)/);
  assert.match(ui,/fetch\("\/api\/supply-chain", \{ signal \}\)/);
});

test('recognized dependency ranges are excluded from lookup, offline matches and versioned export', async t => {
  const hooks=registerHooks({resolve(specifier,context,nextResolve){
    if (specifier==='./cisaKevCatalog' || specifier==='./osvEvidence') return nextResolve(new URL(`../src/lib/scanner/${specifier.slice(2)}.ts`,import.meta.url).href,context);
    return nextResolve(specifier,context);
  }});
  try {
    const {auditSupplyChain}=await import('../src/lib/scanner/sbomSupplyChainEngine.ts');
    const spy=t.mock.method(globalThis,'fetch',async()=>{throw new Error('unexpected');});
    for (const input of [{manifestJson:{dependencies:{lodash:'^4.17.19'}}},{ecosystem:'pypi',rawManifestText:'PyYAML>=5.3.1'}]) {
      const result=await auditSupplyChain({...input,liveOsvLookup:true});
      assert.equal(result.components[0].versionUnresolved,true);
      assert.equal(result.vulnerabilities.length,0); assert.equal(result.cyclonedxSbom.components.length,0);
      assert.equal(result.osvEvidence.status,'UNAVAILABLE');
    }
    assert.equal(spy.mock.callCount(),0);
  } finally { hooks.deregister(); }
});
