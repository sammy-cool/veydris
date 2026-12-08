import { NextResponse } from "next/server";
import { z } from "zod";
import { enforceRbac } from "@/lib/auth/rbac";
import { triggerScheduledAuditsIfDue } from "@/lib/scheduler/cronEngine";
import { parseJsonBody } from "@/lib/api/apiResponse";
import {
  getOrCreateScanSchedule,
  upsertScanScheduleAtomic,
  countTargetsDueBefore,
} from "@/lib/repositories/settingsRepository";

const frequencySchema = z.enum(["manual", "6h", "daily", "weekly"]);

export async function GET(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR", "AUDITOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const schedule = await getOrCreateScanSchedule(rbac.auth.workspaceId);

    // Check count of targets due
    const windowHoursMap: Record<string, number> = {
      "6h": 6,
      daily: 24,
      weekly: 168,
    };
    const maxHours = windowHoursMap[schedule.frequency] || 24;
    const cutoffTime = new Date(Date.now() - maxHours * 3600 * 1000);

    const targetsDueCount = await countTargetsDueBefore(cutoffTime, rbac.auth.workspaceId);

    return NextResponse.json({
      frequency: schedule.enabled ? schedule.frequency : "manual",
      enabled: schedule.enabled,
      lastRunAt: schedule.lastRunAt?.toISOString() || null,
      targetsDueCount,
    });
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
    let safeEnabled = enabled;
    if (isManualMode) {
      safeEnabled = false;
    }

    const schedule = await upsertScanScheduleAtomic({
      workspaceId: rbac.auth.workspaceId,
      frequency: safeFrequency,
      enabled: safeEnabled,
    });

    let auditExecution = null;
    if (triggerNow === true) {
      auditExecution = await triggerScheduledAuditsIfDue({ workspaceId: rbac.auth.workspaceId });
    }

    return NextResponse.json({
      success: true,
      schedule,
      auditExecution,
    });
  } catch {
    return NextResponse.json({ error: "Failed to update scan schedule" }, { status: 500 });
  }
}
