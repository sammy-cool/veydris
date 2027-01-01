import { NextResponse } from "next/server";
import { APP_META } from "@/constants";
import { getEnvAudit } from "@/config/env";
import { getTelemetryConfig } from "@/config/telemetry";
import { getDatabaseDriverLabel, probeDatabaseLatencyMs } from "@/lib/repositories/systemRepository";
import { getHeartbeatStatus } from "@/lib/services/autonomousHeartbeat";
import { validateRequestAuth } from "@/lib/auth/apiKeyValidator";
import { logger } from "@/lib/logger";

const noStore = { "Cache-Control": "no-store, private" };
const buildRevision = process.env.VEYDRIS_COMPILED_REVISION || null;

export async function HEAD() {
  try {
    await probeDatabaseLatencyMs(2500);
    return new Response(null, { status: 200, headers: noStore });
  } catch (error: unknown) {
    // Keep liveness probe returning 200 within 2.5s so transient Turso cold-wakes do not crash-loop the Render pod
    logger.warn("Health check HEAD database probe degraded", { error });
    return new Response(null, { status: 200, headers: { ...noStore, "X-Veydris-Db-Status": "reconnecting" } });
  }
}

export async function GET(req: Request) {
  let strict = false;
  try {
    strict = req ? new URL(req.url, "http://localhost").searchParams.get("strict") === "true" : false;
  } catch {
    strict = false;
  }
  let dbLatencyMs: number | null = null;
  let dbStatus: "connected" | "reconnecting" = "connected";

  try {
    dbLatencyMs = await probeDatabaseLatencyMs(2500);
  } catch (error: unknown) {
    dbStatus = "reconnecting";
    logger.warn("Health check database probe failed or timed out", { error });
    if (strict) {
      return NextResponse.json(
        {
          status: "unhealthy",
          buildRevision,
          timestamp: new Date().toISOString(),
          error: "Database connection failure",
        },
        { status: 503, headers: noStore }
      );
    }
  }

  const auth = req ? await validateRequestAuth(req).catch(() => null) : null;
  const isAdmin = Boolean(auth?.authenticated && auth.userRole === "ADMIN");

  const basePayload = {
    status: dbStatus === "connected" ? "healthy" : "degraded",
    timestamp: new Date().toISOString(),
    uptimeSec: Math.round(process.uptime()),
    version: APP_META.version,
    buildRevision,
    database: {
      status: dbStatus,
      latencyMs: dbLatencyMs,
      ...(isAdmin ? { driver: getDatabaseDriverLabel() } : {}),
    },
    // Availability labels describe the public execution policy, not runtime tests.
    engineStatusBasis: "configuration_not_probe",
    engines: {
      dastScanner: "paused",
      webSpider: "paused",
      astSastAnalyzer: "not_probed",
      nucleiRuleEngine: "not_probed",
      cvss31Calculator: "not_probed",
      stressWorkerPool: "model_only",
      totp2fa: "not_probed",
      auditTrail: "not_probed",
      sseEventBus: "not_probed",
      hotfixPatchGenerator: "not_probed",
    },
  };

  if (!isAdmin) {
    return NextResponse.json(basePayload, { headers: noStore });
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
  }, { headers: noStore });
}
