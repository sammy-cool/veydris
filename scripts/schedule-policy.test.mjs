import test from "node:test";
import assert from "node:assert/strict";
import {
  describePausedSchedule,
  isScheduleExecutionRequested,
  SCHEDULE_PAUSED_CODE,
  triggerScheduledAuditsIfDue,
} from "../src/lib/scheduler/schedulePolicy.ts";

test("all trigger-now requests are denied regardless of saved frequency", () => {
  for (const enabled of [true, false]) {
    for (const manual of [true, false]) {
      assert.equal(isScheduleExecutionRequested(enabled, manual, true), true);
    }
  }
});

test("automatic enablement is denied and disabled preferences remain editable", () => {
  assert.equal(isScheduleExecutionRequested(true, false, false), true);
  assert.equal(isScheduleExecutionRequested(false, false, false), false);
  assert.equal(isScheduleExecutionRequested(true, true, false), false);
  assert.equal(isScheduleExecutionRequested(false, true, false), false);
});

test("legacy enabled schedule is reported as paused without mutating its preference", () => {
  const schedule = Object.freeze({ frequency: "weekly", enabled: true, lastRunAt: new Date("2026-01-01T00:00:00Z") });
  assert.deepEqual(describePausedSchedule(schedule), {
    frequency: "manual", enabled: false, configuredFrequency: "weekly", configuredEnabled: true,
    lastRunAt: "2026-01-01T00:00:00.000Z", targetsDueCount: 0, executionAvailable: false, reason: SCHEDULE_PAUSED_CODE,
  });
  assert.equal(schedule.enabled, true);
});

test("disabled schedules preserve history absence and never appear active", () => {
  const status = describePausedSchedule({ frequency: "daily", enabled: false });
  assert.equal(status.configuredFrequency, "daily");
  assert.equal(status.configuredEnabled, false);
  assert.equal(status.lastRunAt, null);
  assert.equal(status.executionAvailable, false);
});

test("direct execution entry point is side-effect-free and explicitly unavailable", async () => {
  const expected = { scansTriggered: 0, targetsScanned: [], executionAvailable: false, reason: SCHEDULE_PAUSED_CODE };
  const results = await Promise.all([triggerScheduledAuditsIfDue(), triggerScheduledAuditsIfDue()]);
  assert.deepEqual(results, [expected, expected]);
  results[0].targetsScanned.push("caller-owned array");
  assert.deepEqual(await triggerScheduledAuditsIfDue(), expected);
});
