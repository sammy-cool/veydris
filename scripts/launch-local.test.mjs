import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { mkdtemp, readFile, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { resolve } from "node:path";

const run = (args, cwd) => promisify(execFile)(process.execPath, [resolve("public/launch-check.mjs"), ...args], { cwd });
test("rejects external targets, extra arguments, query secrets and invalid ports", async () => {
  for (const args of [["3000","//example.org"],["3000","/?token=x"],["80","/"],["65536","/"],["3000","/","extra"]])
    await assert.rejects(run(args), { code: 2 });
});
for (const code of [200, 302, 503, "oversize", "timeout", "connection"]) {
  test("loopback measurement " + code, async t => {
    const cwd = await mkdtemp(resolve(tmpdir(), "launch-"));
    let active = 0, peak = 0, count = 0;
    const server = createServer((req, res) => {
      assert.equal(req.url, "/catalog");
      count++;
      const revision = ["A".repeat(40), "b".repeat(40), "invalid", ["a".repeat(40), "b".repeat(40)]][count - 1];
      if (code === 200 && revision) res.setHeader("X-Veydris-Build-Revision", revision);
      peak = Math.max(peak, ++active);
      if (code === "timeout") return;
      if (code === "connection") return res.destroy();
      if (code === "oversize") return res.end(Buffer.alloc(2 ** 20 + 1));
      setTimeout(() => {
        active--;
        res.writeHead(code, { location: "/redirect" });
        res.end("private content");
      }, 30);
    });
    t.after(async () => { server.close(); await rm(cwd, { recursive: true, force: true }); });
    await new Promise(done => server.listen(0, "127.0.0.1", done));
    const result = run([String(server.address().port), "/catalog"], cwd);
    if (code === 200) await result;
    else await assert.rejects(result, { code: 1 });
    const [file] = await readdir(cwd);
    const data = await readFile(resolve(cwd, file), "utf8");
    assert.ok(!data.includes("private content"));
    const { phases } = JSON.parse(data);
    assert.equal(count, code === 200 ? 40 : 1);
    assert.equal(peak, code === 200 ? 4 : 1);
    assert.equal(phases[0].samples[0].status, code);
    assert.deepEqual(phases.map(p => p.samples.length), code === 200 ? [20,20] : [1]);
    if (code === 200) {
      assert.deepEqual(phases[0].samples.slice(0, 5).map(sample => sample.revision),
        ["a".repeat(40), "b".repeat(40), undefined, undefined, undefined]);
    }
  });
}
