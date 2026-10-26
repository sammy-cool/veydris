import { NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";

export async function GET() {
  try {
    // Probe database connectivity
    await prisma.$queryRaw`SELECT 1`;

    return NextResponse.json({
      status: "healthy",
      timestamp: new Date().toISOString(),
      uptimeSec: Math.round(process.uptime()),
      version: "1.0.0",
      environment: process.env.NODE_ENV || "development",
      database: "connected (SQLite)",
      plugins: ["SecurityHeadersPlugin", "DnsSecurityPlugin", "ExposureScannerPlugin", "OwaspTop10Plugin"],
      stressEngine: "active",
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
