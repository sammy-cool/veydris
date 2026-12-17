import { test } from "node:test";
import assert from "node:assert/strict";
import { selectSeedMode, hasExistingData } from "./seed-policy.mjs";

const local = { production: false, remote: false };
const mode = (args, config = local) => selectSeedMode({ args, ...config });

test("default bootstrap never selects demo reset", () => {
  assert.equal(mode([]), "bootstrap");
  assert.equal(mode(["--bootstrap"]), "bootstrap");
  assert.equal(mode(["--if-empty"]), "demo-if-empty");
  assert.equal(mode(["--force-demo"]), "reset-demo");
});

test("production and remote databases never permit explicit demo resets", () => {
  for (const remote of [false, true]) {
    const config = { production: true, remote };
    assert.equal(mode([], config), "bootstrap");
    assert.equal(mode(["--if-empty"], config), "bootstrap");
    assert.throws(() => mode(["--force-demo"], config), /forbidden/);
  }
  assert.throws(() => mode([], { production: false, remote: true }), /requires NODE_ENV/);
});

test("unknown or conflicting options fail before database work", () => {
  assert.throws(() => mode(["--force-dmo"]), /Choose exactly one/);
  assert.throws(() => mode(["--bootstrap", "--force-demo"]), /Choose exactly one/);
});

const models = ["user", "target", "apiKey", "vulnerability", "scanJob", "complianceAudit", "workspace", "auditLog", "scanSchedule", "codeAnalysis", "customRule", "webhookConfig", "sonarConfig", "revokedSession", "passwordResetToken", "teamMember", "rateLimitRecord"];
const database = (populated) => Object.fromEntries(models.map((name) => [name, {
  count: async (args) => {
    if (name === "workspace") assert.deepEqual(args, { where: { id: { not: "ws_default" } } });
    return name === populated ? 1 : 0;
  },
}]));

test("demo-if-empty recognizes every checked kind of existing application data", async () => {
  assert.equal(await hasExistingData(database()), false);
  for (const model of models) assert.equal(await hasExistingData(database(model)), true, model);
  const unavailable = database();
  unavailable.apiKey.count = async () => { throw new Error("read failed"); };
  await assert.rejects(hasExistingData(unavailable), /read failed/);
});
