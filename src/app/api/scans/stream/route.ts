import { prisma } from "@/lib/db/prisma";
import { calculateSecurityScore } from "@/lib/domain/calculator";
import { inspectTargetTlsAndHealth } from "@/lib/scanner/tlsInspector";
import { SecurityPluginContext, ScanFindingInput } from "@/lib/domain/ports";
import { SecurityHeadersPlugin } from "@/lib/scanner/plugins/headers";
import { DnsSecurityPlugin } from "@/lib/scanner/plugins/dns";
import { ExposureScannerPlugin } from "@/lib/scanner/plugins/exposure";
import { OwaspTop10Plugin } from "@/lib/scanner/plugins/owasp";
import { CustomRulesScannerPlugin } from "@/lib/scanner/customRulesEngine";
import { WebCrawlerSpider } from "@/lib/scanner/spider";
import { dispatchScanWebhookAlert } from "@/lib/notifications/webhookDispatcher";
import { ScanProfile, Severity, VulnerabilityStatus } from "@/types";
import { enforceRbac } from "@/lib/auth/rbac";
import { parseJsonBody } from "@/lib/api/apiResponse";
import { validateSsrfTarget } from "@/lib/security/ssrfValidator";

export async function POST(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const parsedBody = await parseJsonBody<Record<string, unknown>>(req);
    if (!parsedBody.ok) return parsedBody.response;
    const { targetId, targetUrl, profile = "OWASP_TOP_10", mockMode = false } = parsedBody.data;

    const VALID_STREAM_PROFILES: ScanProfile[] = ["FAST_RECON", "OWASP_TOP_10", "FULL_DAST", "SSL_AUDIT"];
    if (typeof profile !== "string" || !VALID_STREAM_PROFILES.includes(profile as ScanProfile)) {
      return new Response(
        JSON.stringify({ error: `Invalid scan profile. Must be one of: ${VALID_STREAM_PROFILES.join(", ")}` }),
        { status: 400, headers: { "Content-Type": "application/json" } }
      );
    }

    let target = null;
    if (typeof targetId === "string" && targetId.trim()) {
      target = await prisma.target.findUnique({ where: { id: targetId.trim() } });
      if (target && !mockMode) {
        const ssrfCheck = await validateSsrfTarget(target.url);
        if (!ssrfCheck.valid) {
          return new Response(JSON.stringify({ error: `SSRF Security Violation: ${ssrfCheck.error}` }), {
            status: 403,
            headers: { "Content-Type": "application/json" },
          });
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
          return new Response(JSON.stringify({ error: `SSRF Security Violation: ${ssrfCheck.error}` }), {
            status: 403,
            headers: { "Content-Type": "application/json" },
          });
        }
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
      return new Response(JSON.stringify({ error: "Target not found" }), {
        status: 400,
        headers: { "Content-Type": "application/json" },
      });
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

        let scanJob: any = null;
        try {
          const startTime = Date.now();
          const allFindings: ScanFindingInput[] = [];
          const allLogs: string[] = [];

          emit({
            type: "START",
            message: `[Orchestrator] Launching ${profile} against ${resolvedTarget.url}`,
            progress: 5,
            targetName: resolvedTarget.name,
          });

          // Create initial database ScanJob
          scanJob = await prisma.scanJob.create({
            data: {
              targetId: resolvedTarget.id,
              profile: profile as ScanProfile,
              status: "RUNNING",
              startedAt: new Date(),
            },
          });

          // Dynamic Spider Crawl
          emit({
            type: "LOG",
            message: `[Spider] Crawling internal attack surface and form handlers...`,
            progress: 10,
          });
          const crawlResult = await WebCrawlerSpider.crawl(resolvedTarget.url, {
            mockMode: Boolean(mockMode),
            maxPages: profile === "FULL_DAST" ? 20 : 8,
          });
          emit({
            type: "LOG",
            message: `[Spider] Discovered ${crawlResult.totalDiscovered} endpoints and ${crawlResult.formsFound} forms in ${crawlResult.durationMs}ms`,
            progress: 15,
          });

          const ctx: SecurityPluginContext = {
            targetUrl: resolvedTarget.url,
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
          emit({
            type: "LOG",
            message: "[HeadersPlugin] Probing HTTP response headers, CORS & TLS downgrade defense...",
            progress: 20,
          });
          const headersPlugin = new SecurityHeadersPlugin();
          const headersRes = await headersPlugin.execute(ctx);
          allFindings.push(...headersRes.findings);
          allLogs.push(...headersRes.logs);
          for (const f of headersRes.findings) {
            emit({ type: "FINDING", finding: f });
          }

          // Step 2: DNS Security & Spoofing
          emit({
            type: "LOG",
            message: "[DnsPlugin] Resolving SPF / DMARC records for domain security posture...",
            progress: 45,
          });
          const dnsPlugin = new DnsSecurityPlugin();
          const dnsRes = await dnsPlugin.execute(ctx);
          allFindings.push(...dnsRes.findings);
          allLogs.push(...dnsRes.logs);
          for (const f of dnsRes.findings) {
            emit({ type: "FINDING", finding: f });
          }

          // Step 3: Sensitive Exposure Check
          if (profile !== "FAST_RECON") {
            emit({
              type: "LOG",
              message: "[ExposurePlugin] Scanning sensitive paths (/.env, /.git/HEAD, backups)...",
              progress: 70,
            });
            const exposurePlugin = new ExposureScannerPlugin();
            const exposureRes = await exposurePlugin.execute(ctx);
            allFindings.push(...exposureRes.findings);
            allLogs.push(...exposureRes.logs);
            for (const f of exposureRes.findings) {
              emit({ type: "FINDING", finding: f });
            }
          }

          // Step 4: OWASP Top 10 Injection
          if (profile === "OWASP_TOP_10" || profile === "FULL_DAST") {
            emit({
              type: "LOG",
              message: "[OwaspPlugin] Simulating SQL injection & reflected XSS input reflection...",
              progress: 88,
            });
            const owaspPlugin = new OwaspTop10Plugin();
            const owaspRes = await owaspPlugin.execute(ctx);
            allFindings.push(...owaspRes.findings);
            allLogs.push(...owaspRes.logs);
            for (const f of owaspRes.findings) {
              emit({ type: "FINDING", finding: f });
            }
          }

          // Step 4b: Custom Enterprise Security Rules
          emit({
            type: "LOG",
            message: "[CustomRules] Evaluating custom enterprise security policies and data matchers...",
            progress: 92,
          });
          const customPlugin = new CustomRulesScannerPlugin();
          const customRes = await customPlugin.execute(ctx);
          allFindings.push(...customRes.findings);
          allLogs.push(...customRes.logs);
          for (const f of customRes.findings) {
            emit({ type: "FINDING", finding: f });
          }

          // Step 5: Save findings to database
          emit({
            type: "LOG",
            message: `[Orchestrator] Persisting ${allFindings.length} findings to SQLite database...`,
            progress: 95,
          });

          // Save findings with de-duplication to prevent duplicate score penalties
          for (const f of allFindings) {
            const existingVuln = await prisma.vulnerability.findFirst({
              where: {
                targetId: resolvedTarget.id,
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
                  targetId: resolvedTarget.id,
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

          const durationSec = Math.max(1, Math.round((Date.now() - startTime) / 1000));
          allLogs.push(`[Orchestrator] Scan execution finished with ${allFindings.length} findings in ${durationSec}s`);

          // Update scanJob record
          const completedScan = await prisma.scanJob.update({
            where: { id: scanJob.id },
            data: {
              status: "COMPLETED",
              findingsCount: allFindings.length,
              durationSec,
              logs: JSON.stringify(allLogs),
              completedAt: new Date(),
            },
            include: {
              target: { select: { name: true, url: true } },
            },
          });

          // Recalculate target score and re-verify SSL atomically
          const { newScore } = await prisma.$transaction(async (tx) => {
            const targetVulns = await tx.vulnerability.findMany({
              where: { targetId: resolvedTarget.id },
            });
            const sslProbe = await inspectTargetTlsAndHealth(resolvedTarget.url);
            const score = calculateSecurityScore(
              targetVulns.map((v) => ({
                severity: v.severity as Severity,
                status: v.status as VulnerabilityStatus,
              })),
              sslProbe.sslStatus
            );

            await tx.target.update({
              where: { id: resolvedTarget.id },
              data: {
                securityScore: score,
                sslStatus: sslProbe.sslStatus,
                lastScannedAt: new Date(),
              },
            });

            return { newScore: score };
          });

          // Dispatch real-time webhook alert if critical/high vulnerabilities discovered
          dispatchScanWebhookAlert(resolvedTarget.name, resolvedTarget.url, allFindings, newScore).catch(() => null);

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
              await prisma.scanJob.update({
                where: { id: scanJob.id },
                data: {
                  status: "FAILED",
                  completedAt: new Date(),
                  logs: JSON.stringify([`[Orchestrator] Scan execution failed: ${errMsg}`]),
                },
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
  } catch (error: any) {
    return new Response(
      JSON.stringify({ error: "Failed to initiate stream", details: error.message }),
      { status: 500, headers: { "Content-Type": "application/json" } }
    );
  }
}
