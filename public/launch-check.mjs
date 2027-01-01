// Run with Node 24 on the same computer as your own local app.
// No external packages, proxies, credentials or redirect following.
import { get } from "node:http";
import { writeFile } from "node:fs/promises";
import { setTimeout as pause } from "node:timers/promises";

const [, , port, path, ...extra] = process.argv;
if (extra.length || !/^\d{4,5}$/.test(port) || +port < 1024 || +port > 65535 ||
    !/^\/[a-zA-Z0-9/_-]{0,128}$/.test(path) || path.includes("//")) {
  console.error("Use node launch-check.mjs 3000 /products with a local port (1024–65535) and read-only path.");
  process.exit(2);
}

function measure() {
  const start = performance.now();
  return new Promise(resolve => {
    let settled = false;
    function finish(status, revision) {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      const sample = { status, ms: Math.ceil(performance.now() - start) };
      if (typeof revision === "string" && /^[a-f0-9]{40}$/i.test(revision)) {
        sample.revision = revision.toLowerCase();
      }
      resolve(sample);
    }
    const req = get({ hostname: "127.0.0.1", port: Number(port), path, agent: false }, res => {
      let bytes = 0;
      res.on("data", chunk => {
        bytes += chunk.length;
        if (bytes > 2 ** 20) {
          finish("oversize");
          res.destroy();
        }
      });
      res.on("end", () => finish(res.statusCode, res.headers["x-veydris-build-revision"]));
      res.on("error", () => finish("connection"));
    });
    const timer = setTimeout(() => { finish("timeout"); req.destroy(); }, 3000);
    req.on("error", () => finish("connection"));
  });
}
const started = new Date().toISOString();
const phases = [];
for (const parallel of [1, 4]) {
  const samples = [];
  const start = performance.now();
  for (let i = 0; i < 20; i += parallel) {
    if (i) await pause(150);
    const batch = await Promise.all(Array.from({ length: parallel }, measure));
    samples.push(...batch);
    console.log(parallel + " at once • " + samples.length + "/20", batch);
    if (batch.some(({ status }) => !(status >= 200 && status < 300))) break;
  }
  phases.push({ parallel, samples, elapsedMs: Math.ceil(performance.now() - start) });
  if (samples.some(({ status }) => !(status >= 200 && status < 300))) {
    console.error("Stopped after a failed batch. Review the saved report before retrying.");
    process.exitCode = 1;
    break;
  }
}
const file = "launch-" + Date.now() + ".json";
await writeFile(file, JSON.stringify({ format: "local-http-1", started, path, phases }), { flag: "wx" });
console.log("Open in Veydris:", file);
