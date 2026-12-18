import { NextResponse } from "next/server";
import { z } from "zod";
import { enforceRbac } from "@/lib/auth/rbac";
import {
  describePausedSchedule,
  isScheduleExecutionRequested,
  SCHEDULE_PAUSED_CODE,
  SCHEDULE_PAUSED_MESSAGE,
} from "@/lib/scheduler/schedulePolicy";
import { parseJsonBody } from "@/lib/api/apiResponse";
import {
  getOrCreateScanSchedule,
  upsertScanScheduleAtomic,
} from "@/lib/repositories/settingsRepository";

const frequencySchema = z.enum(["manual", "6h", "daily", "weekly"]);

export async function GET(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR", "AUDITOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const schedule = await getOrCreateScanSchedule(rbac.auth.workspaceId);

    return NextResponse.json(describePausedSchedule(schedule));
  } catch {
    return NextResponse.json({ error: "Failed to load scan schedule" }, { status: 500 });
  }
}

export async function POST(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const parsedBody = await parseJsonBody<Record<string, unknown>>(req);
    if (!parsedBody.ok) return parsedBody.response;
    const { frequency, enabled = true, triggerNow = false } = parsedBody.data;
    let safeFrequency: "6h" | "daily" | "weekly" | undefined;
    let isManualMode = false;
    if (frequency !== undefined) {
      const parsedFreq = frequencySchema.safeParse(typeof frequency === "string" ? frequency.trim() : frequency);
      if (!parsedFreq.success) {
        return NextResponse.json(
          { error: "Invalid frequency. Must be one of: manual, 6h, daily, weekly" },
          { status: 400 }
        );
      }
      if (parsedFreq.data === "manual") {
        isManualMode = true;
        safeFrequency = "daily";
      } else {
        safeFrequency = parsedFreq.data;
      }
    }
    if (typeof enabled !== "boolean") {
      return NextResponse.json({ error: "'enabled' must be a boolean." }, { status: 400 });
    }
    if (typeof triggerNow !== "boolean") {
      return NextResponse.json({ error: "'triggerNow' must be a boolean." }, { status: 400 });
    }
    if (isScheduleExecutionRequested(enabled, isManualMode, triggerNow)) {
      return NextResponse.json({ error: SCHEDULE_PAUSED_MESSAGE, code: SCHEDULE_PAUSED_CODE }, { status: 409 });
    }

    const schedule = await upsertScanScheduleAtomic({
      workspaceId: rbac.auth.workspaceId,
      frequency: safeFrequency,
      enabled: false,
    });

    return NextResponse.json({
      success: true,
      schedule,
      auditExecution: null,
      executionAvailable: false,
      reason: SCHEDULE_PAUSED_CODE,
    });
  } catch {
    return NextResponse.json({ error: "Failed to update scan schedule" }, { status: 500 });
  }
}
