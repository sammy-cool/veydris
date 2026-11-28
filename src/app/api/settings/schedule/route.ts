import { NextResponse } from "next/server";
import { z } from "zod";
import { prisma } from "@/lib/db/prisma";
import { enforceRbac } from "@/lib/auth/rbac";
import { triggerScheduledAuditsIfDue } from "@/lib/scheduler/cronEngine";
import { parseJsonBody } from "@/lib/api/apiResponse";

const frequencySchema = z.enum(["6h", "daily", "weekly"]);

export async function GET(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR", "AUDITOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    let schedule = await prisma.scanSchedule.findFirst();
    if (!schedule) {
      schedule = await prisma.scanSchedule.create({
        data: {
          frequency: "daily",
          enabled: true,
        },
      });
    }

    // Check count of targets due
    const windowHoursMap: Record<string, number> = {
      "6h": 6,
      daily: 24,
      weekly: 168,
    };
    const maxHours = windowHoursMap[schedule.frequency] || 24;
    const cutoffTime = new Date(Date.now() - maxHours * 3600 * 1000);

    const targetsDueCount = await prisma.target.count({
      where: {
        OR: [
          { lastScannedAt: null },
          { lastScannedAt: { lt: cutoffTime } },
        ],
      },
    });

    return NextResponse.json({
      frequency: schedule.frequency,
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
    if (frequency !== undefined) {
      const parsedFreq = frequencySchema.safeParse(typeof frequency === "string" ? frequency.trim() : frequency);
      if (!parsedFreq.success) {
        return NextResponse.json(
          { error: "Invalid frequency. Must be one of: 6h, daily, weekly" },
          { status: 400 }
        );
      }
      safeFrequency = parsedFreq.data;
    }
    const safeEnabled = typeof enabled === "boolean" ? enabled : Boolean(enabled);

    const schedule = await prisma.$transaction(async (tx) => {
      const existing = await tx.scanSchedule.findFirst();
      if (existing) {
        return tx.scanSchedule.update({
          where: { id: existing.id },
          data: {
            frequency: safeFrequency || existing.frequency,
            enabled: safeEnabled,
          },
        });
      }
      return tx.scanSchedule.create({
        data: {
          frequency: safeFrequency || "daily",
          enabled: safeEnabled,
        },
      });
    });

    let auditExecution = null;
    if (triggerNow) {
      auditExecution = await triggerScheduledAuditsIfDue();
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
