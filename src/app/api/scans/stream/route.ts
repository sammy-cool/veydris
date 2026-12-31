import { scanAdmissionError } from "@/lib/scanner/scanAdmissionPolicy";
import { inspectTargetTlsAndHealth } from "@/lib/scanner/tlsInspector";
import { SecurityPluginContext, ScanFindingInput, ISecurityScannerPlugin } from "@/lib/domain/ports";
import { SecurityHeadersPlugin } from "@/lib/scanner/plugins/headers";
import { DnsSecurityPlugin } from "@/lib/scanner/plugins/dns";
import { ExposureScannerPlugin } from "@/lib/scanner/plugins/exposure";
import { OwaspTop10Plugin } from "@/lib/scanner/plugins/owasp";
import { CustomRulesScannerPlugin } from "@/lib/scanner/customRulesEngine";
import { WebSocketSecurityPlugin } from "@/lib/scanner/plugins/websocket";
import { SsrfOastCanaryPlugin } from "@/lib/scanner/plugins/ssrfOast";
import { CorsExploitPocPlugin } from "@/lib/scanner/plugins/corsPoc";
import { WebCrawlerSpider } from "@/lib/scanner/spider";
import { dispatchScanWebhookAlert } from "@/lib/notifications/webhookDispatcher";
import { labelScanStreamEvent, scanResultEvidence, scanOutputLogs } from "@/lib/scanner/scanEvidence";
import { ScanProfile } from "@/types";
import { enforceRbac } from "@/lib/auth/rbac";
import { parseJsonBody } from "@/lib/api/apiResponse";
import { validateSsrfTarget } from "@/lib/security/ssrfValidator";
import { checkRateLimit, getClientIp } from "@/lib/security/rateLimiter";
import { findTargetById } from "@/lib/repositories/targetRepository";
import { acquireScanSlotWithWait, releaseScanSlot } from "@/lib/scanner/scanQueueManager";
import {
  createScanJobRecord,
  persistScanCompletion,
  resolveOrCreateScanTarget,
} from "@/lib/repositories/scanRepository";

import { captureScanCredentials, createScanExecutionBoundary, type ScanExecutionBoundary } from "@/lib/scanner/scanExecutionBoundary";

const VALID_STREAM_PROFILES: readonly ScanProfile[] = [
  "FAST_RECON",
  "OWASP_TOP_10",
  "FULL_DAST",
  "SSL_AUDIT",
];

function jsonStreamError(error: string, status: number, extraHeaders?: Record<string, string>) {
  return new Response(JSON.stringify({ error }), {
    status,
    headers: { "Content-Type": "application/json", ...extraHeaders },
  });
}

async function recordStreamFailure(boundary: ScanExecutionBoundary | undefined, logs: string[], errorMessage: string): Promise<void> {
  if (!boundary) return;
  try {
    await boundary.fail([...logs, `[Orchestrator] Scan execution failed: ${errorMessage}`]);
  } catch {
    // Release the worker and close the stream even if failure persistence is unavailable.
  }
}

async function runStreamPluginStep(params: {
  plugin: ISecurityScannerPlugin;
  ctx: SecurityPluginContext;
  startMessage: string;
  progress: number;
  emit: (data: Record<string, unknown>) => void;
  allFindings: ScanFindingInput[];
  allLogs: string[];
  check: () => Promise<void>;
}): Promise<void> {
  const { plugin, ctx, startMessage, progress, emit, allFindings, allLogs, check } = params;
  await check();
  ctx.signal?.throwIfAborted();
  emit({ type: "LOG", message: startMessage, progress });
  ctx.signal?.throwIfAborted();
  try {
    const res = await plugin.execute(ctx);
    await check();
    ctx.signal?.throwIfAborted();
    allFindings.push(...res.findings);
    allLogs.push(...res.logs);
    for (const f of res.findings) {
      emit({ type: "FINDING", finding: f });
    }
  } catch (err: unknown) {
    ctx.signal?.throwIfAborted();
    const msg = err instanceof Error ? err.message : String(err);
    const errLine = `[Orchestrator] Scan incomplete: ${plugin.name} failed: ${msg}`;
    allLogs.push(errLine);
    emit({ type: "LOG", message: errLine, progress });
    throw new Error(errLine, { cause: err });
  }
}

async function validateTargetUrlSsrfIfLive(
  url: string,
  mockMode: boolean
): Promise<Response | null> {
  if (mockMode) return null;
  const ssrfCheck = await validateSsrfTarget(url);
  if (!ssrfCheck.valid) {
    return jsonStreamError(`SSRF Security Violation: ${ssrfCheck.error}`, 403);
  }
  return null;
}

async function resolveStreamTarget(params: {
  targetId: unknown;
  targetUrl: unknown;
  mockMode: boolean;
  workspaceId: string;
}): Promise<{ target?: Awaited<ReturnType<typeof resolveOrCreateScanTarget>>; errorResponse?: Response }> {
  const { targetId, targetUrl, mockMode, workspaceId } = params;
  if (typeof targetId === "string" && targetId.trim()) {
    const existing = await findTargetById(targetId.trim(), workspaceId);
    if (!existing) {
      return { errorResponse: jsonStreamError("Target not found", 404) };
    }
    const ssrfErr = await validateTargetUrlSsrfIfLive(existing.url, mockMode);
    return ssrfErr ? { errorResponse: ssrfErr } : { target: existing };
  }

  if (typeof targetUrl === "string" && targetUrl.trim()) {
    const trimmed = targetUrl.trim();
    const formattedUrl = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
    const ssrfErr = await validateTargetUrlSsrfIfLive(formattedUrl, mockMode);
    if (ssrfErr) return { errorResponse: ssrfErr };
    const created = await resolveOrCreateScanTarget({
      targetUrl: formattedUrl,
      workspaceId,
    });
    return { target: created };
  }

  return { errorResponse: jsonStreamError("Valid targetId or targetUrl is required", 400) };
}

async function runProfileStreamPlugins(params: {
  safeProfile: ScanProfile;
  ctx: SecurityPluginContext;
  emit: (data: Record<string, unknown>) => void;
  allFindings: ScanFindingInput[];
  allLogs: string[];
  check: () => Promise<void>;
}): Promise<void> {
  const { safeProfile, ctx, emit, allFindings, allLogs, check } = params;

  await runStreamPluginStep({
    plugin: new SecurityHeadersPlugin(),
    ctx,
    startMessage: "[HeadersPlugin] Probing HTTP response headers, CORS & TLS downgrade defense...",
    progress: 20,
    emit,
    allFindings,
    allLogs,
    check,
  });

  if (safeProfile !== "SSL_AUDIT") {
    await runStreamPluginStep({
      plugin: new DnsSecurityPlugin(),
      ctx,
      startMessage: "[DnsPlugin] Resolving SPF / DMARC records for domain security posture...",
      progress: 35,
      emit,
      allFindings,
      allLogs,
      check,
    });
  }

  if (safeProfile !== "OWASP_TOP_10" && safeProfile !== "FULL_DAST") {
    return;
  }

  const deepPlugins: Array<{ plugin: ISecurityScannerPlugin; startMessage: string; progress: number }> = [
    { plugin: new ExposureScannerPlugin(), startMessage: "[ExposurePlugin] Scanning sensitive paths (/.env, /.git/HEAD, backups)...", progress: 50 },
    { plugin: new OwaspTop10Plugin(), startMessage: "[OwaspPlugin] Simulating SQL injection & reflected XSS input reflection...", progress: 65 },
    { plugin: new WebSocketSecurityPlugin(), startMessage: "[WebSocketPlugin] Auditing WebSocket upgrade origin & transport posture...", progress: 75 },
    { plugin: new SsrfOastCanaryPlugin(), startMessage: "[SsrfOastPlugin] Probing blind SSRF parameters with OAST canary verification...", progress: 82 },
    { plugin: new CorsExploitPocPlugin(), startMessage: "[CorsPocPlugin] Auditing cross-origin reflection & credential leakage...", progress: 88 },
    { plugin: new CustomRulesScannerPlugin(), startMessage: "[CustomRules] Evaluating custom enterprise security policies and data matchers...", progress: 92 },
  ];

  for (const step of deepPlugins) {
    await runStreamPluginStep({
      plugin: step.plugin,
      ctx,
      startMessage: step.startMessage,
      progress: step.progress,
      emit,
      allFindings,
      allLogs,
      check,
    });
  }
}

export async function POST(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }
    if (req.signal.aborted) return jsonStreamError("Scan request aborted", 499);

    const clientIp = getClientIp(req);
    const rl = checkRateLimit(`scan_stream_${clientIp}`, 15, 60000);
    if (!rl.allowed) {
      return jsonStreamError(
        `Scan stream rate limit exceeded. Try again in ${rl.resetSeconds}s.`,
        429,
        { "Retry-After": String(rl.resetSeconds) }
      );
    }

    const parsedBody = await parseJsonBody<Record<string, unknown>>(req);
    if (!parsedBody.ok) return parsedBody.response;
    if (req.signal.aborted) return jsonStreamError("Scan request aborted", 499);
    const { targetId, targetUrl, profile = "OWASP_TOP_10", mockMode = false } = parsedBody.data;

    if (typeof mockMode !== "boolean") {
      return jsonStreamError("'mockMode' must be a boolean.", 400);
    }
    if (typeof profile !== "string" || !VALID_STREAM_PROFILES.includes(profile as ScanProfile)) {
      return jsonStreamError(
        `Invalid scan profile. Must be one of: ${VALID_STREAM_PROFILES.join(", ")}`,
        400
      );
    }
    const safeProfile = profile as ScanProfile;

    const admissionError = scanAdmissionError(mockMode);
    if (admissionError) return new Response(JSON.stringify(admissionError.body), { status: admissionError.status, headers: { "Content-Type": "application/json" } });

    const resolved = await resolveStreamTarget({
      targetId,
      targetUrl,
      mockMode,
      workspaceId: rbac.auth.workspaceId,
    });
    if (req.signal.aborted) return jsonStreamError("Scan request aborted", 499);
    if (resolved.errorResponse || !resolved.target) {
      return resolved.errorResponse || jsonStreamError("Target not found", 404);
    }

    const encoder = new TextEncoder();
    const resolvedTarget = resolved.target;
    const credentials = captureScanCredentials(req);
    const cancellation = new AbortController();
    const signal = AbortSignal.any([req.signal, cancellation.signal]);
    let streamClosed = false;

    function closeStream(controller: ReadableStreamDefaultController<Uint8Array>) {
      if (streamClosed) return;
      streamClosed = true;
      try {
        controller.close();
      } catch {
        // The controller may already be closed on client abort.
      }
    }

    const stream = new ReadableStream<Uint8Array>({
      async start(controller) {
        let guard: ReturnType<ScanExecutionBoundary["active"]> | undefined;
        function discardStream() {
          if (streamClosed) return;
          streamClosed = true;
          controller.error(new Error("Scan progress stream closed"));
        }
        const emit = (data: Record<string, unknown>) => {
          if (streamClosed || signal.aborted || guard?.signal.aborted) return;
          try {
            const frame = encoder.encode(`data: ${JSON.stringify(labelScanStreamEvent(mockMode, data))}\n\n`);
            if (frame.byteLength > (controller.desiredSize ?? 0)) {
              discardStream();
              cancellation.abort();
              return;
            }
            controller.enqueue(frame);
          } catch {
            streamClosed = true;
            cancellation.abort();
          }
        };

        let scanJob: { id: string } | null = null;
        let slotAcquired = false;
        let boundary: ScanExecutionBoundary | undefined;
        const allLogs: string[] = [];
        try {
          signal.throwIfAborted();
          const allFindings: ScanFindingInput[] = [];

          scanJob = await createScanJobRecord(resolvedTarget.id, safeProfile, "QUEUED");
          boundary = createScanExecutionBoundary(credentials, rbac.auth, {
            scanJobId: scanJob.id,
            targetId: resolvedTarget.id,
            targetUrl: resolvedTarget.url,
            workspaceId: rbac.auth.workspaceId,
            profile: safeProfile,
          });
          slotAcquired = await acquireScanSlotWithWait(scanJob.id, signal);
          if (!slotAcquired) {
            await boundary.fail(["[Orchestrator] Client aborted stream before scan slot opened."]).catch(() => null);
            return;
          }
          await boundary.start(signal);
          guard = boundary.active(signal);
          guard.signal.addEventListener("abort", discardStream, { once: true });
          await guard.check();
          const startTime = Date.now();

          emit({
            type: "START",
            message: `[Orchestrator] Launching ${safeProfile} against ${resolvedTarget.url}`,
            progress: 5,
            targetName: resolvedTarget.name,
          });


          emit({
            type: "LOG",
            message: `[Spider] Crawling internal attack surface and form handlers...`,
            progress: 10,
          });
          guard.signal.throwIfAborted();
          const crawlResult = await WebCrawlerSpider.crawl(resolvedTarget.url, {
            mockMode,
            maxPages: safeProfile === "FULL_DAST" ? 20 : 8,
            signal: guard.signal,
          });
          await guard.check();
          emit({
            type: "LOG",
            message: `[Spider] Discovered ${crawlResult.totalDiscovered} endpoints and ${crawlResult.formsFound} forms in ${crawlResult.durationMs}ms`,
            progress: 15,
          });

          const ctx: SecurityPluginContext = {
            targetUrl: resolvedTarget.url,
            signal: guard.signal,
            workspaceId: resolvedTarget.workspaceId,
            timeoutMs: 6000,
            mockMode,
            endpoints: crawlResult.endpoints.map((e) => e.url),
            discoveredEndpoints: crawlResult.endpoints.map((e) => ({
              url: e.url,
              method: e.method,
              parameterNames: e.parameterNames,
              source: e.source,
            })),
          };

          await runProfileStreamPlugins({ safeProfile, ctx, emit, allFindings, allLogs, check: guard.check });
          await guard.check();

          emit({
            type: "LOG",
            message: mockMode ? "Recording simulation history only..." : `[Orchestrator] Saving ${allFindings.length} findings...`,
            progress: 95,
          });

          const durationSec = Math.max(1, Math.round((Date.now() - startTime) / 1000));
          allLogs.push(`[Orchestrator] Scan execution finished with ${allFindings.length} findings in ${durationSec}s`);

          const sslProbe = mockMode
            ? { sslStatus: "Unknown" }
            : await inspectTargetTlsAndHealth(resolvedTarget.url);
          await guard.check();
          boundary.beginCompletion();
          guard.signal.throwIfAborted();

          const { updatedScan: completedScan, newScore } = await persistScanCompletion({
            scanJobId: scanJob.id,
            targetId: resolvedTarget.id,
            findings: allFindings,
            durationSec,
            logs: allLogs,
            sslStatus: sslProbe.sslStatus,
            mockMode,
            completionScope: boundary.scope,
            completionSignal: guard.signal,
          });

          await guard.check();
          if (!mockMode && newScore !== null) dispatchScanWebhookAlert(
            resolvedTarget.name,
            resolvedTarget.url,
            allFindings,
            newScore,
            resolvedTarget.workspaceId
          ).catch(() => null);

          emit({
            type: "COMPLETE",
            progress: 100,
            message: mockMode ? "Simulation complete. No findings or posture changes stored." : `[Orchestrator] Audit complete! Monitored posture score: ${newScore}/100`,
            scanJob: {
              id: completedScan.id,
              targetId: completedScan.targetId,
              targetName: completedScan.target.name,
              targetUrl: completedScan.target.url,
              profile: completedScan.profile,
              status: completedScan.status,
              findingsCount: completedScan.findingsCount,
              durationSec: completedScan.durationSec,
              logs: scanOutputLogs(mockMode, allLogs),
              ...scanResultEvidence(mockMode, allFindings, newScore),
            },
          });
        } catch (err: unknown) {
          const causeMessage = err instanceof Error ? err.message : "Scan execution failed";
          const errMsg = signal.aborted
            ? "Client aborted scan stream before completion."
            : causeMessage;
          await recordStreamFailure(boundary, scanOutputLogs(mockMode, allLogs), errMsg);

          emit({
            type: "ERROR",
            message: `[Orchestrator] Failure: ${errMsg}`,
          });
        } finally {
          guard?.signal.removeEventListener("abort", discardStream);
          guard?.stop();
          if (slotAcquired && scanJob?.id) {
            releaseScanSlot(scanJob.id);
          }
          closeStream(controller);
        }
      },
      cancel() {
        streamClosed = true;
        cancellation.abort();
      },
    }, { highWaterMark: 1_048_576, size: (frame) => frame.byteLength });

    return new Response(stream, {
      headers: {
        "Content-Type": "text/event-stream; charset=utf-8",
        "Cache-Control": "no-store, no-transform",
        "Connection": "keep-alive",
      },
    });
  } catch {
    return jsonStreamError("Failed to initiate stream", 500);
  }
}
