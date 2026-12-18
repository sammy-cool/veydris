/** Scheduled execution is intentionally unavailable until durable authorization exists. */
export const SCHEDULE_PAUSED_CODE = "SCHEDULE_EXECUTION_PAUSED";
export const SCHEDULE_PAUSED_MESSAGE = "Scheduled scans are paused pending execution authorization and network safety verification.";

export function isScheduleExecutionRequested(enabled: boolean, manual: boolean, triggerNow: boolean): boolean {
  return triggerNow || (enabled && !manual);
}

export function describePausedSchedule(schedule: { frequency: string; enabled: boolean; lastRunAt?: Date | null }) {
  return {
    frequency: "manual",
    enabled: false,
    configuredFrequency: schedule.frequency,
    configuredEnabled: schedule.enabled,
    lastRunAt: schedule.lastRunAt?.toISOString() ?? null,
    targetsDueCount: 0,
    executionAvailable: false,
    reason: SCHEDULE_PAUSED_CODE,
  };
}

/** No target lookup, network request, job creation or posture mutation is permitted. */
export function triggerScheduledAuditsIfDue(): Promise<{
  scansTriggered: number;
  targetsScanned: string[];
  executionAvailable: false;
  reason: string;
}> {
  return Promise.resolve({ scansTriggered: 0, targetsScanned: [], executionAvailable: false, reason: SCHEDULE_PAUSED_CODE });
}
