import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { readFindingFilters, findingQuery, nextFindingFilters, parseFindingPage, FINDING_PAGE_SIZE } from '../src/lib/dashboard/findingPage.ts';

const filters = (value = '') => readFindingFilters(new URLSearchParams(value));
const item = {id:'f1',targetId:'t1',title:'Recorded finding',severity:'INFO',status:'OPEN',cvssScore:0,affectedUrl:'https://example.test',httpMethod:'GET',description:'Test record',detectedAt:'2026-01-01T00:00:00.000Z'};
const envelope = (items = [item], total = 51, page = 1) => ({ items, total, page, limit: FINDING_PAGE_SIZE, totalPages: Math.ceil(total/FINDING_PAGE_SIZE) });

test('committed filters round trip without losing literal ALL search or special target characters', () => {
  const input = filters('targetId=t%26a&severity=INFO&status=OPEN&q=ALL&page=2');
  assert.deepEqual(filters(findingQuery(input)), input);
  assert.equal(findingQuery(input).get('q'), 'ALL');
  assert.equal(findingQuery(input).get('targetId'), 't&a');
});
test('page numbers are bounded and malformed values are normalized', () => {
  for (const value of ['-1','0','1.2','NaN','1e5','999999999999']) assert.equal(filters(`page=${value}`).page,1);
  assert.equal(filters('page=1001').page,1000);
  assert.equal(filters('page=2').page,2);
});
test('changing filters resets pagination while page navigation preserves committed query', () => {
  const old = filters('targetId=t1&severity=INFO&q=sample&page=4');
  assert.deepEqual(nextFindingFilters(old,{status:'RESOLVED'}), {...old,status:'RESOLVED',page:1});
  assert.deepEqual(nextFindingFilters(old,{page:5}), {...old,page:5});
});
test('list and CSV share identical filter and page parameters', () => {
  const scope = filters('targetId=t1&severity=INFO&status=OPEN&q=sample&page=2');
  const list = findingQuery(scope,'paginated');
  const csv = findingQuery(scope,'csv');
  assert.equal(list.get('format'),'paginated'); assert.equal(csv.get('format'),'csv');
  list.delete('format'); csv.delete('format');
  assert.equal(list.toString(),csv.toString());
  assert.equal(csv.get('limit'),'50');
});
test('valid empty and populated responses retain reported counts without inventing evidence', () => {
  assert.deepEqual(parseFindingPage(envelope([],0),filters()).items,[]);
  const result = parseFindingPage(envelope(),filters('targetId=t1&severity=INFO&status=OPEN'));
  assert.equal(result.items[0].cvssScore,0); assert.equal(result.total,51); assert.equal(result.totalPages,2);
  assert.equal(parseFindingPage(envelope([],50,2),filters('page=2')).page,2);
});
test('malformed envelopes and mismatched pages fail rather than display an empty list', () => {
  for (const payload of [null,[],{},envelope([item],51,2),{...envelope(),total:-1},{...envelope(),totalPages:9},{...envelope(),limit:100},envelope(Array(51).fill(item))]) {
    assert.throws(()=>parseFindingPage(payload,filters()), /Invalid finding page/);
  }
});
test('malformed records and wrong target, severity or status fail closed in the client', () => {
  for (const record of [{...item,cvssScore:NaN},{...item,title:null},{...item,cveId:{}},{...item,severity:'UNKNOWN'},{...item,targetId:'t2'},{...item,status:'RESOLVED'}]) {
    assert.throws(()=>parseFindingPage(envelope([record]),filters('targetId=t1&severity=INFO&status=OPEN')), /mismatched finding record/);
  }
});
test('UI uses one paginated read, committed scope key and checks export scope before download', () => {
  const source = readFileSync(new URL('../src/app/dashboard/vulnerabilities/page.tsx',import.meta.url),'utf8');
  assert.match(source,/JSON\.stringify\(\[sessionUser\.workspaceId, sessionUser\.email, sessionUser\.role, scopeKey\]\)/);
  assert.match(source,/key=\{contentKey\}/);
  assert.match(source,/findingQuery\(filters, "paginated"\)/);
  assert.match(source,/findingQuery\(filters, "csv"\)/);
  assert.match(source,/findingQuery\(current\).toString\(\) !== findingQuery\(filters\).toString\(\)/);
  assert.doesNotMatch(source,/fetchGlobalCounts|setVulnerabilities\(Array.isArray/);
  const repo = readFileSync(new URL('../src/lib/repositories/vulnerabilityRepository.ts',import.meta.url),'utf8');
  assert.match(repo,/orderBy: \[\{ cvssScore: "desc" \}, \{ detectedAt: "desc" \}, \{ id: "asc" \}\]/);
});
