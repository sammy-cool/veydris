import { test } from "node:test";
import assert from "node:assert/strict";
import { selectSeedMode, hasExistingData } from "./seed-policy.mjs";

const local = { production: false, remote: false };
const mode = (args, config = local) => selectSeedMode({ args, ...config });

test("bootstrap does not insert demo data and all destructive modes are denied", () => {
  assert.equal(mode([]), "bootstrap");
  assert.equal(mode(["--bootstrap"]), "bootstrap");
  assert.throws(() => mode(["--if-empty"]), /isolated verification/);
  assert.throws(() => mode(["--force-demo"]), /forbidden/);
});

test("demo fixtures require an isolated local verification database", () => {
  const isolated = { ...local, isolatedVerification: true };
  assert.equal(mode(["--if-empty"], isolated), "demo-if-empty");
  assert.throws(() => mode(["--force-demo"], isolated), /forbidden/);
  for (const remote of [false, true]) {
    const config = { production: true, remote, isolatedVerification: true };
    assert.equal(mode([], config), "bootstrap");
    assert.throws(() => mode(["--if-empty"], config), /isolated verification/);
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
