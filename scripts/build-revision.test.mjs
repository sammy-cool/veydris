import assert from "node:assert/strict";
import test from "node:test";
import { normalizeBuildRevision, resolveBuildRevision } from "../src/config/build-revision.mjs";

const render = "a".repeat(40);
const override = "b".repeat(40);

test("normalizes a full SHA and does not expose other build environment values", () => {
  assert.equal(normalizeBuildRevision(render.toUpperCase()), render);
  for (const value of [undefined, 42, "main", render + "\n", render.slice(0, 12), "private=token"]) {
    assert.equal(normalizeBuildRevision(value), null);
  }
});

test("uses a valid explicit build SHA, then the platform SHA, and otherwise leaves revision unknown", () => {
  assert.equal(resolveBuildRevision({ VEYDRIS_BUILD_REVISION: override, RENDER_GIT_COMMIT: render }), override);
  assert.equal(resolveBuildRevision({ VEYDRIS_BUILD_REVISION: "main", RENDER_GIT_COMMIT: render }), render);
  assert.equal(resolveBuildRevision({ VEYDRIS_COMPILED_REVISION: override }), null);
});
