import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { scanAdmissionError } from "../src/lib/scanner/scanAdmissionPolicy.ts";

const source = (file) => readFileSync(new URL(`../${file}`, import.meta.url), "utf8");

test("only explicit boolean true admits sample-only execution", () => {
  assert.equal(scanAdmissionError(true), null);
  assert.equal(scanAdmissionError(false)?.status, 403);
  assert.equal(scanAdmissionError(false)?.body.code, "LIVE_SCAN_PAUSED");
});

test("malformed modes are rejected without coercion", () => {
  for (const mode of [undefined, null, "true", "false", 0, 1, {}, [], [true]]) {
    assert.equal(scanAdmissionError(mode)?.status, 400);
    assert.equal(scanAdmissionError(mode)?.body.code, "INVALID_SCAN_MODE");
  }
});

test("both POST entry points default to refusal and check admission before target or job operations", () => {
  for (const [file, resolution] of [
    ["src/app/api/scans/route.ts", "resolveValidatedScanTarget("],
    ["src/app/api/scans/stream/route.ts", "resolveStreamTarget("],
  ]) {
    const post = source(file).split("export async function POST(req: Request)")[1];
    assert.ok(post);
    assert.match(post, /mockMode = false/);
    const gate = post.indexOf("scanAdmissionError(mockMode)");
    const reject = post.indexOf("if (admissionError) return");
    assert.ok(gate > post.indexOf("await enforceRbac") && reject > gate);
    assert.ok(reject < post.indexOf(resolution));
    assert.ok(reject < post.indexOf("createScanJobRecord("));
  }
});

test("dashboard requests explicitly select simulation and display the restriction", () => {
  for (const file of ["src/app/dashboard/page.tsx", "src/app/dashboard/scans/page.tsx", "src/app/dashboard/targets/page.tsx"]) {
    const text = source(file);
    assert.match(text, /mockMode: true/);
    assert.doesNotMatch(text, /mockMode: false|mockMode: !isLiveProbe/);
    assert.match(text, /[Ss]imulat/);
  }
});

test("settings no longer generates unsupported live DAST gates or a fallback perfect score", () => {
  const text = source("src/app/dashboard/settings/page.tsx");
  assert.doesNotMatch(text, /buildCiSnippet|\.newSecurityScore \/\/ 100|\/api\/scans\?wait=true/);
  assert.match(text, /Live scan workflow generation is paused/);
  assert.match(text, /Previously generated workflows must not interpret a rejected scan/);
});
