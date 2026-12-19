import { test } from 'node:test';
import assert from 'node:assert/strict';
import { registerHooks } from 'node:module';
import { readFileSync } from 'node:fs';
const hook = registerHooks({resolve(specifier,context,nextResolve){
  if (specifier==='../api/boundedJson') return nextResolve(new URL('../src/lib/api/boundedJson.ts',import.meta.url).href,context);
  return nextResolve(specifier,context);
}});
const { executeRevisionPr, repositoryScopeAllowed, validateRevisionInput, validBranch }=await import('../src/lib/remediation/githubRevision.ts');
hook.deregister();
const input={workspaceId:'workspace-test',repo:'example/repository',baseBranch:'main',branchName:'veydris/reviewed',filePath:'src/security.ts',remediatedContent:'export const reviewed = true;\n',commitMessage:'Reviewed replacement',prTitle:'Review replacement',prBody:'Not a verified fix',githubToken:'fixture-token',expectedBaseSha:'a'.repeat(40),expectedFileSha:'b'.repeat(40)};
const json = (value,status=200)=>new Response(JSON.stringify(value),{status});
const ref=(branch,sha=input.expectedBaseSha)=>({ref:`refs/heads/${branch}`,object:{sha}});
const responses=()=>[json(ref('main')),json({type:'file',path:input.filePath,sha:input.expectedFileSha}),json(ref(input.branchName),201),json(ref(input.branchName)),json({commit:{sha:'c'.repeat(40)}}),json({number:42,draft:true,html_url:'https://github.com/example/repository/pull/42'},201)];
function setup(t,queue=responses()) {
  const old=process.env.VEYDRIS_GITHUB_PR_SCOPES;
  process.env.VEYDRIS_GITHUB_PR_SCOPES='workspace-test:example/repository';
  t.after(()=>{if(old===undefined) delete process.env.VEYDRIS_GITHUB_PR_SCOPES;else process.env.VEYDRIS_GITHUB_PR_SCOPES=old;});
  return t.mock.method(globalThis,'fetch',async()=>{assert.ok(queue.length,'unexpected request');return queue.shift();});
}
const run=(changes={},options={})=>executeRevisionPr({...input,...changes},{authorize:async()=>true,...options});
const writes=spy=>spy.mock.calls.filter(call=>call.arguments[1].method!=='GET');

test('exact workspace/repository scope is mandatory, no wildcard or missing revision fallback',async t=>{
  const spy=setup(t);
  assert.equal(repositoryScopeAllowed('',input.workspaceId,input.repo),false);
  assert.equal(repositoryScopeAllowed('workspace-test:example/*',input.workspaceId,input.repo),false);
  assert.equal(repositoryScopeAllowed('workspace-test:EXAMPLE/REPOSITORY',input.workspaceId,input.repo),true);
  for(const change of [{workspaceId:'other'},{expectedBaseSha:undefined},{expectedFileSha:'x'},{githubToken:''}]) assert.equal((await run(change)).stage,'NOT_STARTED');
  assert.equal(spy.mock.callCount(),0);
});
test('invalid repository path and unsafe refs rejected before dispatch',async t=>{
  const spy=setup(t);
  for(const branchName of ['main','-option','a//b','a/../b','a.lock','a\nb','a.']) assert.ok(validateRevisionInput({...input,branchName}));
  assert.equal(validBranch('release/v1.2.3'),true);
  for(const change of [{repo:'example/..'},{filePath:'src/../x'},{filePath:'/absolute'},{filePath:'bad\npath'}]) assert.equal((await run(change)).success,false);
  assert.equal(spy.mock.callCount(),0);
});
test('exact revision and existing blob checked before any mutation; no fallback on file lookup failure',async t=>{
  const q=responses();q[0]=json(ref('main','d'.repeat(40)));const spy=setup(t,q);
  assert.equal((await run()).stage,'NOT_STARTED');assert.equal(writes(spy).length,0);
  for(const bad of [json({type:'file',path:input.filePath,sha:'d'.repeat(40)}),json({},404),json({type:'dir',path:input.filePath,sha:input.expectedFileSha})]) {
    const list=[json(ref('main')),bad];spy.mock.mockImplementation(async()=>list.shift());
    assert.equal((await run()).stage,'NOT_STARTED');
  }
  assert.equal(writes(spy).length,0);
});
test('live draft PR uses reviewed base and file SHA, fixed origin, exact replacement, bounded no-redirect requests',async t=>{
  const spy=setup(t);const r=await run();assert.equal(r.success,true);assert.equal(r.stage,'PR_CREATED');assert.equal(r.prNumber,42);
  assert.equal(spy.mock.callCount(),6);
  for(const {arguments:[url,opts]} of spy.mock.calls){assert.equal(new URL(url).origin,'https://api.github.com');assert.equal(opts.redirect,'error');assert.equal(opts.credentials,'omit');assert.ok(opts.signal);}
  assert.match(spy.mock.calls[1].arguments[0],new RegExp(`ref=${input.expectedBaseSha}$`));
  const [branch,commit,pr]=writes(spy).map(c=>JSON.parse(c.arguments[1].body));
  assert.equal(branch.sha,input.expectedBaseSha);assert.equal(commit.sha,input.expectedFileSha);assert.equal(Buffer.from(commit.content,'base64').toString(),input.remediatedContent);assert.equal(pr.draft,true);
});
test('branch failure and unexpected branch state never proceed to commit',async t=>{
  const q=responses();q[2]=json({},422);const spy=setup(t,q);
  assert.equal((await run()).stage,'BRANCH_REQUESTED');assert.equal(writes(spy).length,1);
  const list=responses();list[3]=json(ref(input.branchName,'d'.repeat(40)));spy.mock.mockImplementation(async()=>list.shift());
  assert.equal((await run()).stage,'BRANCH_CREATED');assert.equal(writes(spy).length,2);
});
test('authorization revocation before commit or PR blocks later mutations',async t=>{
  const spy=setup(t);let checks=0;
  assert.equal((await run({},{authorize:async()=>++checks<3})).stage,'BRANCH_CREATED');assert.equal(writes(spy).length,1);
  checks=0;const list=responses();spy.mock.mockImplementation(async()=>list.shift());
  const r=await run({},{authorize:async()=>++checks<4});assert.equal(r.stage,'COMMITTED');assert.equal(r.commitSha,'c'.repeat(40));assert.equal(writes(spy).length,3);
});
test('malformed, oversized and redirected response fail without fabricated success or raw errors',async t=>{
  const spy=setup(t,[new Response('x'.repeat(2*1024*1024+1))]);assert.equal((await run()).stage,'NOT_STARTED');
  spy.mock.mockImplementation(async()=>{throw new Error('fixture-token secret');});const failure=await run();assert.equal(failure.success,false);assert.ok(!failure.error.includes('fixture-token'));
  const list=responses();list[5]=json({number:42,draft:true,html_url:'https://example.invalid/secret'});spy.mock.mockImplementation(async()=>list.shift());const result=await run();assert.equal(result.stage,'PR_REQUESTED');assert.equal(result.commitSha,'c'.repeat(40));assert.equal(result.prUrl,undefined);
});
test('concurrency and cancellation prevent subsequent writes and release slot',async t=>{
  let release;const spy=setup(t);spy.mock.mockImplementation(()=>new Promise(resolve=>{release=resolve;}));
  const controller=new AbortController();const pending=run({},{parentSignal:controller.signal});await new Promise(resolve=>setImmediate(resolve));
  assert.equal((await run()).stage,'NOT_STARTED');controller.abort();release(json(ref('main')));assert.equal((await pending).stage,'NOT_STARTED');assert.equal(writes(spy).length,0);
  const list=responses();spy.mock.mockImplementation(async()=>list.shift());assert.equal((await run()).success,true);
});
test('route and form wire explicit current-admin scope and dry-run credentials are excluded',()=>{
  const source=p=>readFileSync(new URL(`../${p}`,import.meta.url),'utf8');
  const route=source('src/app/api/remediation/github-pr/route.ts');assert.match(route,/dryRun = true/);assert.match(route,/auth\.source !== "internal_session"/);assert.match(route,/githubToken: dryRun \? undefined/);assert.match(route,/validateRequestAuth\(req, \{ recordUsage: false \}\)/);
  assert.match(source('src/components/remediation/createPrRequest.ts'),/githubToken: input\.dryRun \? undefined/);
  assert.match(source('scripts/verification-environment.mjs'),/VEYDRIS_GITHUB_PR_SCOPES: ""/);
});
