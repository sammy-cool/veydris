import { NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { enforceRbac } from "@/lib/auth/rbac";
import { triggerScheduledAuditsIfDue } from "@/lib/scheduler/cronEngine";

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
  } catch (error: any) {
    return NextResponse.json({ error: error.message }, { status: 500 });
  }
}

export async function POST(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const body = await req.json();
    const { frequency, enabled = true, triggerNow = false } = body;

    let schedule = await prisma.scanSchedule.findFirst();
    if (schedule) {
      schedule = await prisma.scanSchedule.update({
        where: { id: schedule.id },
        data: {
          frequency: frequency || schedule.frequency,
          enabled,
        },
      });
    } else {
      schedule = await prisma.scanSchedule.create({
        data: {
          frequency: frequency || "daily",
          enabled,
        },
      });
    }

    let auditExecution = null;
    if (triggerNow) {
      auditExecution = await triggerScheduledAuditsIfDue();
    }

    return NextResponse.json({
      success: true,
      schedule,
      auditExecution,
    });
  } catch (error: any) {
    return NextResponse.json({ error: error.message }, { status: 500 });
  }
}
