import { NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { scanOrchestrator } from "@/lib/scanner/orchestrator";
import { calculateSecurityScore } from "@/lib/domain/calculator";
import { inspectTargetTlsAndHealth } from "@/lib/scanner/tlsInspector";
import { validateRequestAuth } from "@/lib/auth/apiKeyValidator";
import { enforceRbac } from "@/lib/auth/rbac";
import { checkRateLimit, getClientIp } from "@/lib/security/rateLimiter";
import { dispatchScanWebhookAlert } from "@/lib/notifications/webhookDispatcher";
import { broadcastSystemEvent } from "@/lib/events/systemEventBus";
import { submitScanToQueue, releaseScanSlot } from "@/lib/scanner/scanQueueManager";
import { ScanProfile, Severity, VulnerabilityStatus } from "@/types";

export async function GET(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR", "AUDITOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const url = new URL(req.url);
    const page = Math.max(1, parseInt(url.searchParams.get("page") || "1", 10) || 1);
    const limit = Math.min(100, Math.max(1, parseInt(url.searchParams.get("limit") || "50", 10) || 50));
    const skip = (page - 1) * limit;

    const [total, scans] = await Promise.all([
      prisma.scanJob.count(),
      prisma.scanJob.findMany({
        skip,
        take: limit,
        orderBy: { createdAt: "desc" },
        include: {
          target: {
            select: { name: true, url: true },
          },
        },
      }),
    ]);

    const mapped = scans.map((s) => ({
      id: s.id,
      targetId: s.targetId,
      targetName: s.target.name,
      targetUrl: s.target.url,
      profile: s.profile,
      status: s.status,
      findingsCount: s.findingsCount,
      durationSec: s.durationSec,
      logs: (JSON.parse(s.logs || "[]") as string[]).slice(-100),
      startedAt: s.startedAt?.toISOString() || null,
      completedAt: s.completedAt?.toISOString() || null,
      createdAt: s.createdAt.toISOString(),
    }));

    if (url.searchParams.get("format") === "paginated") {
      return NextResponse.json({
        items: mapped,
        total,
        page,
        limit,
        totalPages: Math.ceil(total / limit),
      });
    }

    return NextResponse.json(mapped, {
      headers: {
        "X-Total-Count": String(total),
        "X-Page": String(page),
        "X-Limit": String(limit),
      },
    });
  } catch (error: unknown) {
    return NextResponse.json(
      { error: "Failed to fetch scans", details: (error as Error).message },
      { status: 500 }
    );
  }
}

async function executeScanJob(
  scanJobId: string,
  targetId: string,
  targetUrl: string,
  profile: ScanProfile,
  mockMode: boolean
) {
  broadcastSystemEvent("SCAN_PROGRESS", {
    scanId: scanJobId,
    targetId,
    status: "RUNNING",
    progress: 10,
    message: "Security scanning initiated",
  });

  try {
    const result = await scanOrchestrator.runScan(targetUrl, profile, mockMode);

    broadcastSystemEvent("SCAN_PROGRESS", {
      scanId: scanJobId,
      targetId,
      status: "RUNNING",
      progress: 80,
      message: "Probes completed, indexing findings",
    });

    for (const f of result.findings) {
      const existingVuln = await prisma.vulnerability.findFirst({
        where: {
          targetId,
          title: f.title,
          affectedUrl: f.affectedUrl,
          status: { in: ["OPEN", "IN_REVIEW"] },
        },
      });

      if (existingVuln) {
        await prisma.vulnerability.update({
          where: { id: existingVuln.id },
          data: {
            scanJobId,
            detectedAt: new Date(),
            proofOfConcept: f.proofOfConcept || existingVuln.proofOfConcept,
            remediation: f.remediation || existingVuln.remediation,
          },
        });
      } else {
        await prisma.vulnerability.create({
          data: {
            targetId,
            scanJobId,
            title: f.title,
            severity: f.severity,
            cveId: f.cveId || null,
            cweId: f.cweId || null,
            cvssScore: f.cvssScore,
            status: "OPEN",
            affectedUrl: f.affectedUrl,
            httpMethod: f.httpMethod,
            parameter: f.parameter || null,
            description: f.description,
            proofOfConcept: f.proofOfConcept || null,
            remediation: f.remediation || null,
          },
        });
      }
    }

    const durationSec = Math.max(1, Math.round(result.totalDurationMs / 1000));

    const updatedScan = await prisma.scanJob.update({
      where: { id: scanJobId },
      data: {
        status: "COMPLETED",
        findingsCount: result.findings.length,
        durationSec,
        logs: JSON.stringify(result.logs),
        completedAt: new Date(),
      },
      include: {
        target: { select: { name: true, url: true } },
      },
    });

    const { newScore } = await prisma.$transaction(async (tx) => {
      const targetVulns = await tx.vulnerability.findMany({
        where: { targetId },
      });
      const sslProbe = await inspectTargetTlsAndHealth(targetUrl);
      const score = calculateSecurityScore(
        targetVulns.map((v) => ({
          severity: v.severity as Severity,
          status: v.status as VulnerabilityStatus,
        })),
        sslProbe.sslStatus
      );

      await tx.target.update({
        where: { id: targetId },
        data: {
          securityScore: score,
          sslStatus: sslProbe.sslStatus,
          lastScannedAt: new Date(),
        },
      });

      return { newScore: score };
    });

    dispatchScanWebhookAlert(updatedScan.target.name, updatedScan.target.url, result.findings, newScore).catch(() => null);

    broadcastSystemEvent("SCAN_PROGRESS", {
      scanId: scanJobId,
      targetId,
      status: "COMPLETED",
      findingsCount: result.findings.length,
      newSecurityScore: newScore,
    });

    return {
      id: updatedScan.id,
      targetId: updatedScan.targetId,
      targetName: updatedScan.target.name,
      targetUrl: updatedScan.target.url,
      profile: updatedScan.profile,
      status: updatedScan.status,
      findingsCount: updatedScan.findingsCount,
      durationSec: updatedScan.durationSec,
      logs: result.logs,
      findings: result.findings,
      newSecurityScore: newScore,
    };
  } catch (scanError: unknown) {
    await prisma.scanJob.update({
      where: { id: scanJobId },
      data: {
        status: "FAILED",
        completedAt: new Date(),
        logs: JSON.stringify([`[Orchestrator] Scan execution failed: ${(scanError as Error).message}`]),
      },
    });

    broadcastSystemEvent("SCAN_PROGRESS", {
      scanId: scanJobId,
      targetId,
      status: "FAILED",
      error: (scanError as Error).message,
    });

    throw scanError;
  }
}

export async function POST(req: Request) {
  try {
    // 1. Rate limiting check
    const clientIp = getClientIp(req);
    const rl = checkRateLimit(`scan_${clientIp}`, 30, 60000);
    if (!rl.allowed) {
      return NextResponse.json(
        { error: `Rate limit exceeded. Try again in ${rl.resetSeconds}s.` },
        { status: 429 }
      );
    }

    // 2. Headless API Token or Session Verification
    const auth = await validateRequestAuth(req);
    if (!auth.authenticated) {
      return NextResponse.json(
        { error: "Unauthorized: Valid session or API bearer token required to execute scans." },
        { status: 401 }
      );
    }

    const body = await req.json();
    const { targetId, targetUrl, profile = "OWASP_TOP_10", mockMode = false } = body;

    let target = null;
    if (targetId) {
      target = await prisma.target.findUnique({ where: { id: targetId } });
    } else if (targetUrl && typeof targetUrl === "string") {
      let formattedUrl = targetUrl.trim();
      if (!formattedUrl.startsWith("http://") && !formattedUrl.startsWith("https://")) {
        formattedUrl = `https://${formattedUrl}`;
      }
      target = await prisma.target.findFirst({ where: { url: formattedUrl } });
      if (!target) {
        const probe = await inspectTargetTlsAndHealth(formattedUrl);
        let parsedHost = formattedUrl;
        try {
          parsedHost = new URL(formattedUrl).hostname || formattedUrl;
        } catch {}
        target = await prisma.target.create({
          data: {
            name: parsedHost,
            url: formattedUrl,
            environment: "production",
            securityScore: probe.securityScore,
            sslStatus: probe.sslStatus,
          },
        });
      }
    }

    if (!target) {
      return NextResponse.json({ error: "Valid targetId or targetUrl is required" }, { status: 400 });
    }

    // Create ScanJob record
    const scanJob = await prisma.scanJob.create({
      data: {
        targetId: target.id,
        profile: profile as ScanProfile,
        status: "RUNNING",
        startedAt: new Date(),
      },
    });

    const url = new URL(req.url);
    const waitParam = url.searchParams.get("wait");
    const shouldWait =
      waitParam === "true" ||
      (waitParam !== "false" && body.wait !== false && (body.wait === true || Boolean(mockMode)));

    if (shouldWait) {
      try {
        const scanResult = await executeScanJob(scanJob.id, target.id, target.url, profile as ScanProfile, Boolean(mockMode));
        return NextResponse.json(scanResult, { status: 201 });
      } finally {
        releaseScanSlot(scanJob.id);
      }
    }

    // Submit to Memory-Bounded Concurrency Queue
    const queueResult = submitScanToQueue({
      scanJobId: scanJob.id,
      targetId: target.id,
      targetUrl: target.url,
      profile: profile as ScanProfile,
      mockMode: Boolean(mockMode),
      executeFn: executeScanJob,
    });

    if (queueResult.status === "QUEUED") {
      await prisma.scanJob.update({
        where: { id: scanJob.id },
        data: { status: "QUEUED" },
      });
    }

    return NextResponse.json(
      {
        id: scanJob.id,
        targetId: target.id,
        targetName: target.name,
        targetUrl: target.url,
        profile: scanJob.profile,
        status: queueResult.status,
        queuePosition: queueResult.queuePosition,
        message:
          queueResult.status === "QUEUED"
            ? `Scan queued (Position ${queueResult.queuePosition}) to protect server memory bounds. Execution will start automatically.`
            : "Scan job queued and executing asynchronously in background",
      },
      { status: 202 }
    );
  } catch (error: unknown) {
    return NextResponse.json(
      { error: "Failed to execute scan", details: (error as Error).message },
      { status: 500 }
    );
  }
}
