import { scanAdmissionError } from "@/lib/scanner/scanAdmissionPolicy";
import { NextResponse } from "next/server";
import { scanOrchestrator, ScanExecutionError } from "@/lib/scanner/orchestrator";
import { inspectTargetTlsAndHealth } from "@/lib/scanner/tlsInspector";
import { enforceRbac } from "@/lib/auth/rbac";
import { parseJsonBody, clampPaginationLimit } from "@/lib/api/apiResponse";
import { SCANNER_CONSTANTS } from "@/constants";
import { validateSsrfTarget } from "@/lib/security/ssrfValidator";
import { checkRateLimit, getClientIp } from "@/lib/security/rateLimiter";
import { dispatchScanWebhookAlert } from "@/lib/notifications/webhookDispatcher";
import { broadcastSystemEvent } from "@/lib/events/systemEventBus";
import {
  acquireScanSlotWithWait,
  releaseScanSlot,
  submitScanToQueue,
} from "@/lib/scanner/scanQueueManager";
import {
  createScanJobRecord,
  persistScanCompletion,
  queryScans,
  resolveOrCreateScanTarget,
} from "@/lib/repositories/scanRepository";
import { scanEvidenceMode, scanResultEvidence, scanOutputLogs } from "@/lib/scanner/scanEvidence";
import { ScanProfile } from "@/types";
import { captureScanCredentials, createScanExecutionBoundary, type ScanExecutionBoundary } from "@/lib/scanner/scanExecutionBoundary";

export async function GET(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR", "AUDITOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const url = new URL(req.url);
    const page = Math.max(1, parseInt(url.searchParams.get("page") || "1", 10) || 1);
    const limit = clampPaginationLimit(url.searchParams.get("limit"), 50, 100);

    const { total, items } = await queryScans(page, limit, rbac.auth.workspaceId);

    if (url.searchParams.get("format") === "paginated") {
      return NextResponse.json({
        items,
        total,
        page,
        limit,
        totalPages: Math.ceil(total / limit),
      });
    }

    return NextResponse.json(items, {
      headers: {
        "X-Total-Count": String(total),
        "X-Page": String(page),
        "X-Limit": String(limit),
      },
    });
  } catch {
    return NextResponse.json(
      { error: "Failed to fetch scans" },
      { status: 500 }
    );
  }
}

async function executeScanJob(
  scanJobId: string,
  targetId: string,
  targetUrl: string,
  profile: ScanProfile,
  mockMode: boolean,
  workspaceId: string,
  boundary: ScanExecutionBoundary,
  signal?: AbortSignal
) {
  let guard: ReturnType<ScanExecutionBoundary["active"]> | undefined;
  try {
    await boundary.start(signal);
    guard = boundary.active(signal);
    await guard.check();

    broadcastSystemEvent(
      "SCAN_PROGRESS",
      {
        scanId: scanJobId,
        targetId,
        status: "RUNNING",
        progress: 10,
        evidenceMode: scanEvidenceMode(mockMode),
        message: mockMode ? "Sample simulation initiated" : "Security scanning initiated",
      },
      workspaceId
    );

    const result = await scanOrchestrator.runScan(targetUrl, profile, mockMode, workspaceId, guard.signal);
    await guard.check();

    broadcastSystemEvent(
      "SCAN_PROGRESS",
      {
        scanId: scanJobId,
        targetId,
        status: "RUNNING",
        progress: 80,
        evidenceMode: scanEvidenceMode(mockMode),
        message: mockMode ? "Sample simulation finished; recording history only" : "Probes completed, indexing findings",
      },
      workspaceId
    );

    const durationSec = Math.max(1, Math.round(result.totalDurationMs / 1000));
    const sslProbe = mockMode
      ? { sslStatus: "Unknown" as const }
      : await inspectTargetTlsAndHealth(targetUrl);
    await guard.check();
    boundary.beginCompletion();
    guard.signal.throwIfAborted();

    const { updatedScan, newScore } = await persistScanCompletion({
      scanJobId,
      targetId,
      findings: result.findings,
      durationSec,
      logs: result.logs,
      sslStatus: sslProbe.sslStatus,
      mockMode,
      completionScope: boundary.scope,
      completionSignal: guard.signal,
    });

    await guard.check();
    if (!mockMode && newScore !== null) dispatchScanWebhookAlert(
      updatedScan.target.name,
      updatedScan.target.url,
      result.findings,
      newScore,
      workspaceId
    ).catch(() => null);

    broadcastSystemEvent(
      "SCAN_PROGRESS",
      {
        scanId: scanJobId,
        targetId,
        status: updatedScan.status,
        evidenceMode: scanEvidenceMode(mockMode),
        findingsCount: updatedScan.findingsCount,
        newSecurityScore: newScore,
      },
      workspaceId
    );

    return {
      id: updatedScan.id,
      targetId: updatedScan.targetId,
      targetName: updatedScan.target.name,
      targetUrl: updatedScan.target.url,
      profile: updatedScan.profile,
      status: updatedScan.status,
      findingsCount: updatedScan.findingsCount,
      durationSec: updatedScan.durationSec,
      logs: scanOutputLogs(mockMode, result.logs),
      ...scanResultEvidence(mockMode, result.findings, newScore),
    };
  } catch (scanError: unknown) {
    const causeMessage = scanError instanceof Error ? scanError.message : String(scanError);
    const errorMessage = signal?.aborted
      ? "Client aborted scan request before completion."
      : causeMessage;
    const failed = await boundary.fail([
      ...scanOutputLogs(mockMode, scanError instanceof ScanExecutionError ? scanError.logs : []),
      `[Orchestrator] Scan execution failed: ${errorMessage}`,
    ]);

    if (failed) broadcastSystemEvent(
      "SCAN_PROGRESS",
      {
        scanId: scanJobId,
        targetId,
        status: "FAILED",
        evidenceMode: scanEvidenceMode(mockMode),
        error: errorMessage,
      },
      workspaceId
    );

    throw scanError;
  } finally {
    guard?.stop();
  }
}

const VALID_SCAN_PROFILES: readonly ScanProfile[] = SCANNER_CONSTANTS.SCAN_PROFILES;

async function resolveValidatedScanTarget(params: {
  targetId: unknown;
  targetUrl: unknown;
  mockMode: boolean;
  workspaceId: string;
}) {
  const { targetId, targetUrl, mockMode, workspaceId } = params;
  const normalizedTargetId = typeof targetId === "string" && targetId.trim() ? targetId.trim() : undefined;
  const normalizedTargetUrl = typeof targetUrl === "string" ? targetUrl.trim() : "";

  if (!mockMode && normalizedTargetUrl) {
    const ssrfCheck = await validateSsrfTarget(normalizedTargetUrl);
    if (!ssrfCheck.valid) {
      return {
        errorResponse: NextResponse.json({ error: `SSRF Security Violation: ${ssrfCheck.error}` }, { status: 403 }),
      };
    }
  }

  const target = await resolveOrCreateScanTarget({
    targetId: normalizedTargetId,
    targetUrl: normalizedTargetUrl || undefined,
    workspaceId,
  });
  if (!target) {
    return {
      errorResponse: NextResponse.json(
        { error: normalizedTargetId ? "Target not found in workspace" : "Valid targetId or targetUrl is required" },
        { status: normalizedTargetId ? 404 : 400 }
      ),
    };
  }

  if (!mockMode) {
    const targetSsrfCheck = await validateSsrfTarget(target.url);
    if (!targetSsrfCheck.valid) {
      return {
        errorResponse: NextResponse.json({ error: `SSRF Security Violation: ${targetSsrfCheck.error}` }, { status: 403 }),
      };
    }
  }
  return { target };
}

async function runWaitScanResponse(params: {
  scanJobId: string;
  target: { id: string; url: string };
  validProfile: ScanProfile;
  mockMode: boolean;
  workspaceId: string;
  signal: AbortSignal;
  boundary: ScanExecutionBoundary;
}): Promise<NextResponse> {
  const { scanJobId, target, validProfile, mockMode, workspaceId, signal, boundary } = params;
  const acquired = await acquireScanSlotWithWait(scanJobId, signal);
  if (!acquired) {
    await boundary.fail(["[Orchestrator] Client aborted request while waiting for scan worker slot."]).catch(() => null);
    return NextResponse.json({ error: "Scan request aborted" }, { status: 499 });
  }
  try {
    const scanResult = await executeScanJob(scanJobId, target.id, target.url, validProfile, mockMode, workspaceId, boundary, signal);
    return NextResponse.json(scanResult, { status: 201 });
  } catch (error) {
    if (signal.aborted) {
      return NextResponse.json({ error: "Scan request aborted" }, { status: 499 });
    }
    throw error;
  } finally {
    releaseScanSlot(scanJobId);
  }
}

export async function POST(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const clientIp = getClientIp(req);
    const rl = checkRateLimit(`scan_${clientIp}`, 30, 60000);
    if (!rl.allowed) {
      return NextResponse.json(
        { error: `Rate limit exceeded. Try again in ${rl.resetSeconds}s.` },
        { status: 429, headers: { "Retry-After": String(rl.resetSeconds) } }
      );
    }

    const parsedBody = await parseJsonBody<Record<string, unknown>>(req);
    if (!parsedBody.ok) return parsedBody.response;
    const body = parsedBody.data;
    const { targetId, targetUrl, profile = "OWASP_TOP_10", mockMode = false } = body;

    if (typeof mockMode !== "boolean") {
      return NextResponse.json({ error: "'mockMode' must be a boolean." }, { status: 400 });
    }
    if (typeof profile !== "string" || !VALID_SCAN_PROFILES.includes(profile as ScanProfile)) {
      return NextResponse.json(
        { error: `Invalid scan profile. Must be one of: ${VALID_SCAN_PROFILES.join(", ")}` },
        { status: 400 }
      );
    }
    const validProfile = profile as ScanProfile;

    const admissionError = scanAdmissionError(mockMode);
    if (admissionError) return NextResponse.json(admissionError.body, { status: admissionError.status });

    const resolved = await resolveValidatedScanTarget({
      targetId,
      targetUrl,
      mockMode,
      workspaceId: rbac.auth.workspaceId,
    });
    if (resolved.errorResponse || !resolved.target) {
      return resolved.errorResponse!;
    }
    const target = resolved.target;

    const scanJob = await createScanJobRecord(target.id, validProfile, "QUEUED");
    const boundary = createScanExecutionBoundary(captureScanCredentials(req), rbac.auth, {
      scanJobId: scanJob.id,
      targetId: target.id,
      targetUrl: target.url,
      workspaceId: rbac.auth.workspaceId,
      profile: validProfile,
    });
    const waitParam = new URL(req.url).searchParams.get("wait");
    const shouldWait =
      waitParam === "true" ||
      (waitParam !== "false" && body.wait !== false && (body.wait === true || mockMode));

    if (shouldWait) {
      return await runWaitScanResponse({
        scanJobId: scanJob.id,
        target,
        validProfile,
        mockMode,
        workspaceId: rbac.auth.workspaceId,
        signal: req.signal,
        boundary,
      });
    }

    const queueResult = submitScanToQueue({
      workspaceId: rbac.auth.workspaceId,
      scanJobId: scanJob.id,
      targetId: target.id,
      targetUrl: target.url,
      profile: validProfile,
      mockMode,
      executeFn: (jobId, tId, tUrl, prof, mock) =>
        executeScanJob(jobId, tId, tUrl, prof, mock, rbac.auth.workspaceId, boundary),
    });

    return NextResponse.json(
      {
        id: scanJob.id,
        targetId: target.id,
        targetName: target.name,
        targetUrl: target.url,
        profile: scanJob.profile,
        status: "QUEUED",
        evidenceMode: scanEvidenceMode(mockMode),
        queuePosition: queueResult.queuePosition,
        message:
          queueResult.status === "QUEUED"
            ? `Scan queued (Position ${queueResult.queuePosition}). Execution requires a fresh authorization and target-state check.`
            : "Scan accepted for asynchronous execution, subject to worker authorization and target-state checks.",
      },
      { status: 202 }
    );
  } catch {
    return NextResponse.json(
      { error: "Failed to execute scan" },
      { status: 500 }
    );
  }
}
