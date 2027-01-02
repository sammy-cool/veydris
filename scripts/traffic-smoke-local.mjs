// Run on the same computer as an isolated fixture you own.
import { createHash, randomUUID } from "node:crypto";
import { writeFile } from "node:fs/promises";
import { get } from "node:http";
import { setTimeout as pause } from "node:timers/promises";

const maxAttempts = 30;
const windowMs = 30_000;
const spacingMs = 1_000;
const requestMs = 3_000;
const maxBytes = 64 * 1024;
const usage = "Use node scripts/traffic-smoke-local.mjs <port> <path> --confirm "
  + "(--expect <exact UTF-8 body> | --expect-sha256 <64 hex digits>). "
  + "Use an isolated read-only route on 127.0.0.1, port 1024–65535.";

function parseArgs([portText, path, ...flags]) {
  const port = Number(portText);
  if (!/^\d{4,5}$/.test(portText) || port < 1024 || port > 65535
      || !/^\/[a-z0-9/_-]{0,128}$/i.test(path) || path.includes("//")
      || /^\/(?:admin|auth|login|logout|register|reset-password)(?:\/|$)/i.test(path)) {
    return null;
  }
  const confirmIndex = flags.indexOf("--confirm");
  // Only accept unambiguous positional forms. Assertion values are never parsed as flags.
  if (flags.length !== 3 || (confirmIndex !== 0 && confirmIndex !== 2)) return null;
  const [option, value] = confirmIndex === 0 ? flags.slice(1) : flags.slice(0, 2);
  if (option === "--expect" && Buffer.byteLength(value) <= maxBytes) {
    const expected = Buffer.from(value);
    return { port, path, matches: body => body.equals(expected) };
  }
  if (option === "--expect-sha256" && /^[a-f0-9]{64}$/i.test(value)) {
    const expected = value.toLowerCase();
    return { port, path, matches: body => createHash("sha256").update(body).digest("hex") === expected };
  }
  return null;
}

function measure({ port, path, matches }, start, runDeadline, signal) {
  const deadline = Math.min(start + requestMs, runDeadline);
  return new Promise(resolve => {
    let status = null;
    let settled = false;
    function finish(outcome) {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal.removeEventListener("abort", cancel);
      const now = performance.now();
      if (outcome !== "cancelled" && now >= deadline) outcome = "timeout";
      if (outcome !== "matched") req.destroy();
      resolve({ status, outcome, durationMs: now - start });
    }

    const cancel = () => finish("cancelled");
    const req = get({ hostname: "127.0.0.1", port, path, method: "GET", agent: false }, res => {
      status = res.statusCode;
      if (status !== 200) return finish("http-status");

      let bytes = 0;
      const chunks = [];
      res.on("data", chunk => {
        bytes += chunk.length;
        if (bytes > maxBytes) finish("oversize");
        else chunks.push(chunk);
      });
      res.on("error", () => finish("connection"));
      res.on("end", () => {
        if (!settled) finish(matches(Buffer.concat(chunks, bytes)) ? "matched" : "mismatch");
      });
    });
    req.on("upgrade", (res, socket) => {
      status = res.statusCode;
      socket.destroy();
      finish("http-status");
    });
    req.on("error", () => finish("connection"));
    req.on("close", () => finish("connection"));
    signal.addEventListener("abort", cancel, { once: true });
    const timer = setTimeout(() => finish("timeout"), Math.max(0, Math.ceil(deadline - performance.now())));
  });
}

async function run(options, signal) {
  const startedAt = new Date().toISOString();
  const started = performance.now();
  const deadline = started + windowMs;
  const attempts = [];
  let next = started;
  let stopReason = "attempt-limit";
  while (attempts.length < maxAttempts && !signal.aborted) {
    const now = performance.now();
    if (now >= deadline) {
      stopReason = "time-limit";
      break;
    }
    if (now < next) {
      await pause(Math.ceil(Math.min(next, deadline) - now), undefined, { signal }).catch(error => {
        if (error.name !== "AbortError") throw error;
      });
      continue;
    }
    const sample = await measure(options, now, deadline, signal);
    attempts.push({ startedAfterMs: now - started, ...sample });
    if (sample.outcome !== "matched") {
      stopReason = sample.outcome;
      break;
    }
    next = now + spacingMs;
  }

  const elapsedMs = performance.now() - started;
  const matched = attempts.filter(sample => sample.outcome === "matched").length;
  const cancelled = attempts.filter(sample => sample.outcome === "cancelled").length;
  const completed = attempts.length - cancelled;
  return {
    format: "veydris-traffic-local-1",
    runnerVersion: 1,
    startedAt,
    path: options.path,
    elapsedMs,
    stopReason: signal.aborted ? "cancelled" : stopReason,
    counts: {
      attempted: attempts.length, completed, matched, failed: completed - matched,
      cancelled, unsent: maxAttempts - attempts.length,
    },
    attempts,
  };
}

const options = parseArgs(process.argv.slice(2));
if (!options) {
  console.error(usage);
  process.exitCode = 2;
} else {
  const controller = new AbortController();
  process.on("SIGINT", () => controller.abort());
  const report = await run(options, controller.signal);
  const json = JSON.stringify(report) + "\n";
  const file = `traffic-local-${randomUUID()}.json`;
  try {
    await writeFile(file, json, { flag: "wx", mode: 0o600 });
    process.stderr.write(`Saved ${file}\n`);
    process.exitCode = report.stopReason === "cancelled" ? 130 : Number(report.counts.failed > 0);
  } catch {
    console.error("Could not save the traffic report. The JSON is available on stdout.");
    process.exitCode = 1;
  }
  process.stdout.write(json);
}
