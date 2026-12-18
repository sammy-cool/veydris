import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { backupChecksum, inspectBackupSnapshot, readBackupSnapshot, MAX_BACKUP_BYTES } from "../src/lib/backup/snapshotIntegrity.ts";

const base = () => ({ schemaVersion: 2, data: { targets: [{ name: "Example fixture" }], scanJobs: [] }, counts: { targets: 1, scanJobs: 0 } });
const checksummed = async (value) => ({ ...value, checksum: await backupChecksum(value) });
const request = (body, headers) => new Request("http://localhost/backup", { method: "POST", body, headers, duplex: "half" });

test("schema v2 digest remains compatible with the historical unkeyed SHA-256 export", async () => {
  const payload = base();
  const checksum = createHash("sha256").update(JSON.stringify(payload)).digest("hex");
  assert.equal(await backupChecksum(payload), checksum);
  assert.deepEqual(await inspectBackupSnapshot({ ...payload, checksum }), { restoreRequested: false, counts: { targets: 1, scanJobs: 0 } });
  assert.deepEqual(await inspectBackupSnapshot({ ...payload, checksum, action: "restore" }), { restoreRequested: true, counts: { targets: 1, scanJobs: 0 } });
});

test("missing checksum and altered records are rejected, not trusted as evidence", async () => {
  await assert.rejects(inspectBackupSnapshot(base()), /checksum mismatch/);
  const payload = await checksummed(base());
  payload.data.targets[0].name = "Changed";
  await assert.rejects(inspectBackupSnapshot(payload), /checksum mismatch/);
});

test("unsupported versions, envelopes and actions fail closed", async () => {
  for (const payload of [null, [], {}, { ...base(), schemaVersion: 3 }, { ...base(), data: [] }]) {
    await assert.rejects(inspectBackupSnapshot(payload), /envelope/);
  }
  await assert.rejects(inspectBackupSnapshot(await checksummed({ ...base(), action: "delete" })), /action/);
});

test("section counts are derived from arrays, not imported claims", async () => {
  for (const payload of [
    { ...base(), counts: { targets: 2 } },
    { ...base(), counts: { vulnerabilities: 3 } },
    { ...base(), data: { targets: ["not a record"] } },
    { ...base(), data: { unknown: [] }, counts: {} },
  ]) await assert.rejects(inspectBackupSnapshot(await checksummed(payload)), /section|count/);
  assert.deepEqual((await inspectBackupSnapshot(await checksummed({ schemaVersion: 2, data: { targets: [] } }))).counts, { targets: 0 });
});

test("read-only parser accepts valid UTF-8 JSON and rejects malformed or oversized inputs", async () => {
  const payload = await checksummed(base());
  assert.deepEqual(await readBackupSnapshot(request(JSON.stringify(payload))), payload);
  await assert.rejects(readBackupSnapshot(request("{")), /Invalid or interrupted/);
  await assert.rejects(readBackupSnapshot(request(new Uint8Array([0xff]))), /Invalid or interrupted/);
  await assert.rejects(readBackupSnapshot(request("{}", { "content-length": String(MAX_BACKUP_BYTES + 1) })), { status: 413 });
  await assert.rejects(readBackupSnapshot(request(new Uint8Array(MAX_BACKUP_BYTES + 1))), { status: 413 });
});

test("stalled request body is rejected and cancelled even if stream cleanup stalls", async () => {
  let cancelled = false;
  const stream = new ReadableStream({ cancel() { cancelled = true; return new Promise(() => {}); } });
  const keepAlive = setTimeout(() => {}, 1000);
  try {
    await assert.rejects(readBackupSnapshot(request(stream), 25), { status: 408 });
    assert.equal(cancelled, true);
    assert.equal(stream.locked, false);
  } finally {
    clearTimeout(keepAlive);
  }
});

test("request cancellation rejects a pending body read", async () => {
  const controller = new AbortController();
  const stream = new ReadableStream();
  const req = new Request("http://localhost/backup", { method: "POST", body: stream, duplex: "half", signal: controller.signal });
  const pending = readBackupSnapshot(req);
  controller.abort();
  await assert.rejects(pending, { status: 408 });
  assert.equal(stream.locked, false);
});
