import { NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { scanOrchestrator } from "@/lib/scanner/orchestrator";
import { calculateSecurityScore } from "@/lib/domain/calculator";
import { inspectTargetTlsAndHealth } from "@/lib/scanner/tlsInspector";
import { validateRequestAuth } from "@/lib/auth/apiKeyValidator";
import { checkRateLimit, getClientIp } from "@/lib/security/rateLimiter";
import { dispatchScanWebhookAlert } from "@/lib/notifications/webhookDispatcher";
import { ScanProfile, Severity, VulnerabilityStatus } from "@/types";

export async function GET() {
  try {
    const scans = await prisma.scanJob.findMany({
      orderBy: { createdAt: "desc" },
      include: {
        target: {
          select: { name: true, url: true },
        },
      },
    });

    const mapped = scans.map((s) => ({
      id: s.id,
      targetId: s.targetId,
      targetName: s.target.name,
      targetUrl: s.target.url,
      profile: s.profile,
      status: s.status,
      findingsCount: s.findingsCount,
      durationSec: s.durationSec,
      logs: JSON.parse(s.logs || "[]"),
      startedAt: s.startedAt?.toISOString() || null,
      completedAt: s.completedAt?.toISOString() || null,
      createdAt: s.createdAt.toISOString(),
    }));

    return NextResponse.json(mapped);
  } catch (error: unknown) {
    return NextResponse.json(
      { error: "Failed to fetch scans", details: (error as Error).message },
      { status: 500 }
    );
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

    // 2. Headless API Token Verification (if Authorization header passed)
    const authHeader = req.headers.get("authorization");
    if (authHeader) {
      const auth = await validateRequestAuth(req);
      if (!auth.authenticated) {
        return NextResponse.json(
          { error: "Invalid or revoked API bearer token." },
          { status: 401 }
        );
      }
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

    // Create queued ScanJob
    const scanJob = await prisma.scanJob.create({
      data: {
        targetId: target.id,
        profile: profile as ScanProfile,
        status: "RUNNING",
        startedAt: new Date(),
      },
    });

    try {
      // Execute scan orchestrator
      const result = await scanOrchestrator.runScan(target.url, profile as ScanProfile, Boolean(mockMode));

      // Save findings to database with de-duplication to prevent duplicate score penalties
      for (const f of result.findings) {
        const existingVuln = await prisma.vulnerability.findFirst({
          where: {
            targetId: target.id,
            title: f.title,
            affectedUrl: f.affectedUrl,
            status: { in: ["OPEN", "IN_REVIEW"] },
          },
        });

        if (existingVuln) {
          await prisma.vulnerability.update({
            where: { id: existingVuln.id },
            data: {
              scanJobId: scanJob.id,
              detectedAt: new Date(),
              proofOfConcept: f.proofOfConcept || existingVuln.proofOfConcept,
              remediation: f.remediation || existingVuln.remediation,
            },
          });
        } else {
          await prisma.vulnerability.create({
            data: {
              targetId: target.id,
              scanJobId: scanJob.id,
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

      // Update scan job record
      const updatedScan = await prisma.scanJob.update({
        where: { id: scanJob.id },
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

      // Recalculate target score and re-verify SSL posture
      const targetVulns = await prisma.vulnerability.findMany({
        where: { targetId: target.id },
      });
      const newScore = calculateSecurityScore(
        targetVulns.map((v) => ({
          severity: v.severity as Severity,
          status: v.status as VulnerabilityStatus,
        }))
      );

      const sslProbe = await inspectTargetTlsAndHealth(target.url);

      await prisma.target.update({
        where: { id: target.id },
        data: {
          securityScore: newScore,
          sslStatus: sslProbe.sslStatus,
          lastScannedAt: new Date(),
        },
      });

      // Dispatch automated alert webhook asynchronously if critical/high vulnerabilities found
      dispatchScanWebhookAlert(updatedScan.target.name, updatedScan.target.url, result.findings, newScore).catch(() => null);

      return NextResponse.json({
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
      });
    } catch (scanError: unknown) {
      // Mark scan job as FAILED with error details
      await prisma.scanJob.update({
        where: { id: scanJob.id },
        data: {
          status: "FAILED",
          completedAt: new Date(),
          logs: JSON.stringify([`[Orchestrator] Scan execution failed: ${(scanError as Error).message}`]),
        },
      });
      throw scanError;
    }
  } catch (error: unknown) {
    return NextResponse.json(
      { error: "Failed to execute scan", details: (error as Error).message },
      { status: 500 }
    );
  }
}
