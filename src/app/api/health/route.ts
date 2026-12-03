import { NextResponse } from "next/server";
import { APP_META } from "@/constants";
import { getEnvAudit } from "@/config/env";
import { getTelemetryConfig } from "@/config/telemetry";
import { getDatabaseDriverLabel, probeDatabaseLatencyMs } from "@/lib/repositories/systemRepository";
import { getHeartbeatStatus } from "@/lib/services/autonomousHeartbeat";
import { validateRequestAuth } from "@/lib/auth/apiKeyValidator";
import { logger } from "@/lib/logger";

export async function HEAD() {
  try {
    await probeDatabaseLatencyMs();
    return new Response(null, { status: 200 });
  } catch {
    return new Response(null, { status: 503 });
  }
}

export async function GET(req: Request) {
  try {
    const dbLatencyMs = await probeDatabaseLatencyMs();

    const auth = req ? await validateRequestAuth(req) : null;
    const isAdmin = Boolean(auth?.authenticated && auth.userRole === "ADMIN");

    const basePayload = {
      status: "healthy",
      timestamp: new Date().toISOString(),
      uptimeSec: Math.round(process.uptime()),
      version: APP_META.version,
      database: {
        status: "connected",
        latencyMs: dbLatencyMs,
        ...(isAdmin ? { driver: getDatabaseDriverLabel() } : {}),
      },
      engines: {
        dastScanner: "active",
        webSpider: "active",
        astSastAnalyzer: "active",
        nucleiRuleEngine: "active",
        cvss31Calculator: "active",
        stressWorkerPool: "active",
        totp2fa: "active",
        auditTrail: "active",
        sseEventBus: "active",
        hotfixPatchGenerator: "active",
      },
    };

    if (!isAdmin) {
      return NextResponse.json(basePayload);
    }

    const telemetry = getTelemetryConfig();
    const memoryUsage = process.memoryUsage();
    return NextResponse.json({
      ...basePayload,
      environment: process.env.NODE_ENV || "development",
      system: {
        heapUsedMb: Math.round(memoryUsage.heapUsed / 1024 / 1024),
        heapTotalMb: Math.round(memoryUsage.heapTotal / 1024 / 1024),
        rssMb: Math.round(memoryUsage.rss / 1024 / 1024),
      },
      heartbeat: getHeartbeatStatus(),
      telemetry: {
        enabled: telemetry.enabled,
        origin: telemetry.origin,
        serviceName: telemetry.serviceName,
      },
      environmentAudit: getEnvAudit(),
    });
  } catch (error: unknown) {
    logger.error("Health check database probe failed", { error });
    return NextResponse.json(
      {
        status: "unhealthy",
        timestamp: new Date().toISOString(),
        error: "Database connection failure",
      },
      { status: 503 }
    );
  }
}
