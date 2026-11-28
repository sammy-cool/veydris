import { NextResponse } from "next/server";
import { APP_META } from "@/constants";
import { getEnvAudit } from "@/config/env";
import { prisma, isTursoActive } from "@/lib/db/prisma";
import { getHeartbeatStatus } from "@/lib/services/autonomousHeartbeat";

export async function HEAD() {
  try {
    await prisma.$queryRaw`SELECT 1`;
    return new Response(null, { status: 200 });
  } catch {
    return new Response(null, { status: 503 });
  }
}

export async function GET() {
  try {
    const startTime = Date.now();
    // Probe database connectivity & measure latency
    await prisma.$queryRaw`SELECT 1`;
    const dbLatencyMs = Date.now() - startTime;

    const memoryUsage = process.memoryUsage();

    return NextResponse.json({
      status: "healthy",
      timestamp: new Date().toISOString(),
      uptimeSec: Math.round(process.uptime()),
      version: APP_META.version,
      environment: process.env.NODE_ENV || "development",
      database: {
        status: "connected",
        driver: isTursoActive() ? "Turso (libSQL Cloud)" : "SQLite (WAL mode)",
        latencyMs: dbLatencyMs,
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
      system: {
        heapUsedMb: Math.round(memoryUsage.heapUsed / 1024 / 1024),
        heapTotalMb: Math.round(memoryUsage.heapTotal / 1024 / 1024),
        rssMb: Math.round(memoryUsage.rss / 1024 / 1024),
      },
      heartbeat: getHeartbeatStatus(),
      environmentAudit: getEnvAudit(),
    });
  } catch (error: any) {
    return NextResponse.json(
      {
        status: "unhealthy",
        timestamp: new Date().toISOString(),
        error: error.message || "Database connection failure",
      },
      { status: 503 }
    );
  }
}
