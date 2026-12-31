import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { DatabaseSync, backup } from "node:sqlite";
import { join } from "node:path";
import { assertVerificationEnvironment } from "./verification-environment.mjs";

assertVerificationEnvironment();
const source = new DatabaseSync(new URL(process.env.DATABASE_URL), { enableForeignKeyConstraints: true });
const copy = join(process.env.VEYDRIS_VERIFICATION_DIR, "restored.db");
const marker = randomUUID();
const rows = db => db.prepare("SELECT * FROM Target ORDER BY id").all();
try {
  source.exec("PRAGMA journal_mode=WAL");
  const [target] = rows(source);
  assert.ok(target, "Seed did not produce a target");
  source.prepare("INSERT INTO Target (id,workspaceId,name,url,updatedAt) VALUES (?,?,?,?,CURRENT_TIMESTAMP)")
    .run(marker, target.workspaceId, "Recovery check", "https://" + marker + ".invalid");
  const expected = rows(source);
  await backup(source, copy);
  assert.equal(source.prepare("DELETE FROM Target WHERE id=?").run(marker).changes, 1);
  const restored = new DatabaseSync(copy);
  try {
    assert.equal(restored.prepare("PRAGMA integrity_check").get().integrity_check, "ok");
    assert.deepEqual(restored.prepare("PRAGMA foreign_key_check").all(), []);
    assert.deepEqual(rows(restored), expected);
    restored.exec("BEGIN");
    assert.equal(restored.prepare("DELETE FROM Target WHERE id=?").run(marker).changes, 1);
    restored.exec("ROLLBACK");
    assert.deepEqual(rows(restored), expected);
    console.log("SQLite recovery verified", expected.length, "target rows, integrity, references and rollback");
  } finally {
    restored.close();
  }
} finally {
  source.close();
}
