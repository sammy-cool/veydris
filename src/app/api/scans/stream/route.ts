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
import { ScanProfile } from "@/types";
import { enforceRbac } from "@/lib/auth/rbac";
import { parseJsonBody } from "@/lib/api/apiResponse";
import { validateSsrfTarget } from "@/lib/security/ssrfValidator";
import { checkRateLimit, getClientIp } from "@/lib/security/rateLimiter";
import { findTargetById } from "@/lib/repositories/targetRepository";
import {
  createScanJobRecord,
  persistScanCompletion,
  resolveOrCreateScanTarget,
  updateScanJobStatus,
} from "@/lib/repositories/scanRepository";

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

async function runStreamPluginStep(params: {
  plugin: ISecurityScannerPlugin;
  ctx: SecurityPluginContext;
  startMessage: string;
  progress: number;
  emit: (data: Record<string, unknown>) => void;
  allFindings: ScanFindingInput[];
  allLogs: string[];
}): Promise<void> {
  const { plugin, ctx, startMessage, progress, emit, allFindings, allLogs } = params;
  emit({ type: "LOG", message: startMessage, progress });
  try {
    const res = await plugin.execute(ctx);
    allFindings.push(...res.findings);
    allLogs.push(...res.logs);
    for (const f of res.findings) {
      emit({ type: "FINDING", finding: f });
    }
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    const errLine = `[Orchestrator] Plugin error in ${plugin.name}: ${msg}`;
    allLogs.push(errLine);
    emit({ type: "LOG", message: errLine, progress });
  }
}

export async function POST(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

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
    const { targetId, targetUrl, profile = "OWASP_TOP_10", mockMode = false } = parsedBody.data;

    if (typeof profile !== "string" || !VALID_STREAM_PROFILES.includes(profile as ScanProfile)) {
      return jsonStreamError(
        `Invalid scan profile. Must be one of: ${VALID_STREAM_PROFILES.join(", ")}`,
        400
      );
    }
    const safeProfile = profile as ScanProfile;

    let target = null;
    if (typeof targetId === "string" && targetId.trim()) {
      target = await findTargetById(targetId.trim(), rbac.auth.workspaceId);
      if (target && !mockMode) {
        const ssrfCheck = await validateSsrfTarget(target.url);
        if (!ssrfCheck.valid) {
          return jsonStreamError(`SSRF Security Violation: ${ssrfCheck.error}`, 403);
        }
      }
    } else if (targetUrl && typeof targetUrl === "string") {
      let formattedUrl = targetUrl.trim();
      if (!formattedUrl.startsWith("http://") && !formattedUrl.startsWith("https://")) {
        formattedUrl = `https://${formattedUrl}`;
      }
      if (!mockMode) {
        const ssrfCheck = await validateSsrfTarget(formattedUrl);
        if (!ssrfCheck.valid) {
          return jsonStreamError(`SSRF Security Violation: ${ssrfCheck.error}`, 403);
        }
      }
      target = await resolveOrCreateScanTarget({
        targetUrl: formattedUrl,
        workspaceId: rbac.auth.workspaceId,
      });
    }

    if (!target) {
      return jsonStreamError("Target not found", 400);
    }

    const encoder = new TextEncoder();
    const resolvedTarget = target;

    const stream = new ReadableStream({
      async start(controller) {
        let streamClosed = false;
        function emit(data: Record<string, unknown>) {
          if (streamClosed) return;
          try {
            controller.enqueue(encoder.encode(`data: ${JSON.stringify(data)}\n\n`));
          } catch {
            streamClosed = true;
          }
        }

        let scanJob: { id: string } | null = null;
        try {
          const startTime = Date.now();
          const allFindings: ScanFindingInput[] = [];
          const allLogs: string[] = [];

          emit({
            type: "START",
            message: `[Orchestrator] Launching ${safeProfile} against ${resolvedTarget.url}`,
            progress: 5,
            targetName: resolvedTarget.name,
          });

          // Create initial database ScanJob
          scanJob = await createScanJobRecord(resolvedTarget.id, safeProfile);

          // Dynamic Spider Crawl
          emit({
            type: "LOG",
            message: `[Spider] Crawling internal attack surface and form handlers...`,
            progress: 10,
          });
          const crawlResult = await WebCrawlerSpider.crawl(resolvedTarget.url, {
            mockMode: Boolean(mockMode),
            maxPages: safeProfile === "FULL_DAST" ? 20 : 8,
          });
          emit({
            type: "LOG",
            message: `[Spider] Discovered ${crawlResult.totalDiscovered} endpoints and ${crawlResult.formsFound} forms in ${crawlResult.durationMs}ms`,
            progress: 15,
          });

          const ctx: SecurityPluginContext = {
            targetUrl: resolvedTarget.url,
            workspaceId: resolvedTarget.workspaceId,
            timeoutMs: 6000,
            mockMode: Boolean(mockMode),
            endpoints: crawlResult.endpoints.map((e) => e.url),
            discoveredEndpoints: crawlResult.endpoints.map((e) => ({
              url: e.url,
              method: e.method,
              parameterNames: e.parameterNames,
              source: e.source,
            })),
          };

          // Step 1: Security Headers & CORS
          await runStreamPluginStep({
            plugin: new SecurityHeadersPlugin(),
            ctx,
            startMessage: "[HeadersPlugin] Probing HTTP response headers, CORS & TLS downgrade defense...",
            progress: 20,
            emit,
            allFindings,
            allLogs,
          });

          // Step 2: DNS Security & Spoofing
          if (safeProfile !== "SSL_AUDIT") {
            await runStreamPluginStep({
              plugin: new DnsSecurityPlugin(),
              ctx,
              startMessage: "[DnsPlugin] Resolving SPF / DMARC records for domain security posture...",
              progress: 35,
              emit,
              allFindings,
              allLogs,
            });
          }

          // Step 3: Exposure, OWASP Top 10, WebSocket, OAST, CORS & Custom Rules (aligned with SecurityScanOrchestrator)
          if (safeProfile === "OWASP_TOP_10" || safeProfile === "FULL_DAST") {
            await runStreamPluginStep({
              plugin: new ExposureScannerPlugin(),
              ctx,
              startMessage: "[ExposurePlugin] Scanning sensitive paths (/.env, /.git/HEAD, backups)...",
              progress: 50,
              emit,
              allFindings,
              allLogs,
            });

            await runStreamPluginStep({
              plugin: new OwaspTop10Plugin(),
              ctx,
              startMessage: "[OwaspPlugin] Simulating SQL injection & reflected XSS input reflection...",
              progress: 65,
              emit,
              allFindings,
              allLogs,
            });

            await runStreamPluginStep({
              plugin: new WebSocketSecurityPlugin(),
              ctx,
              startMessage: "[WebSocketPlugin] Auditing WebSocket upgrade origin & transport posture...",
              progress: 75,
              emit,
              allFindings,
              allLogs,
            });

            await runStreamPluginStep({
              plugin: new SsrfOastCanaryPlugin(),
              ctx,
              startMessage: "[SsrfOastPlugin] Probing blind SSRF parameters with OAST canary verification...",
              progress: 82,
              emit,
              allFindings,
              allLogs,
            });

            await runStreamPluginStep({
              plugin: new CorsExploitPocPlugin(),
              ctx,
              startMessage: "[CorsPocPlugin] Auditing cross-origin reflection & credential leakage...",
              progress: 88,
              emit,
              allFindings,
              allLogs,
            });

            await runStreamPluginStep({
              plugin: new CustomRulesScannerPlugin(),
              ctx,
              startMessage: "[CustomRules] Evaluating custom enterprise security policies and data matchers...",
              progress: 92,
              emit,
              allFindings,
              allLogs,
            });
          }

          // Step 5: Perform TLS probe BEFORE opening database transaction (API-10)
          emit({
            type: "LOG",
            message: `[Orchestrator] Persisting ${allFindings.length} findings to SQLite database...`,
            progress: 95,
          });

          const durationSec = Math.max(1, Math.round((Date.now() - startTime) / 1000));
          allLogs.push(`[Orchestrator] Scan execution finished with ${allFindings.length} findings in ${durationSec}s`);

          const sslProbe = mockMode
            ? { sslStatus: resolvedTarget.sslStatus || "Valid" }
            : await inspectTargetTlsAndHealth(resolvedTarget.url);

          const { updatedScan: completedScan, newScore } = await persistScanCompletion({
            scanJobId: scanJob.id,
            targetId: resolvedTarget.id,
            findings: allFindings,
            durationSec,
            logs: allLogs,
            sslStatus: sslProbe.sslStatus,
          });

          // Dispatch real-time webhook alert if critical/high vulnerabilities discovered
          dispatchScanWebhookAlert(
            resolvedTarget.name,
            resolvedTarget.url,
            allFindings,
            newScore,
            resolvedTarget.workspaceId
          ).catch(() => null);

          emit({
            type: "COMPLETE",
            progress: 100,
            message: `[Orchestrator] Audit complete! Monitored posture score: ${newScore}/100`,
            scanJob: {
              id: completedScan.id,
              targetId: completedScan.targetId,
              targetName: completedScan.target.name,
              targetUrl: completedScan.target.url,
              profile: completedScan.profile,
              status: completedScan.status,
              findingsCount: completedScan.findingsCount,
              durationSec: completedScan.durationSec,
              logs: allLogs,
              findings: allFindings,
              newSecurityScore: newScore,
            },
          });
        } catch (err: unknown) {
          const errMsg = err instanceof Error ? err.message : "Scan execution failed";
          try {
            if (scanJob?.id) {
              await updateScanJobStatus(scanJob.id, "FAILED", {
                completedAt: new Date(),
                logs: [`[Orchestrator] Scan execution failed: ${errMsg}`],
              });
            }
          } catch {
            // Best-effort job failure status update
          }

          emit({
            type: "ERROR",
            message: `[Orchestrator] Failure: ${errMsg}`,
          });
        } finally {
          if (!streamClosed) {
            streamClosed = true;
            try {
              controller.close();
            } catch {
              // Stream controller may already be closed on client abort
            }
          }
        }
      },
    });

    return new Response(stream, {
      headers: {
        "Content-Type": "text/event-stream; charset=utf-8",
        "Cache-Control": "no-cache, no-transform",
        "Connection": "keep-alive",
      },
    });
  } catch {
    return jsonStreamError("Failed to initiate stream", 500);
  }
}
