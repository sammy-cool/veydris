import {
  ISecurityScannerPlugin,
  SecurityPluginContext,
  SecurityPluginExecutionResult,
  ScanFindingInput,
} from "@/lib/domain/ports";
import { OastManager } from "@/lib/scanner/oastManager";
import { safeScannerFetch } from "@/lib/scanner/safeFetch";

/**
 * Autonomous Out-of-Band SSRF Canary Detection Plugin
 * Injects non-intrusive correlation tokens into URL and redirection parameters
 * to verify blind Server-Side Request Forgery without external third-party telemetry.
 */
export class SsrfOastCanaryPlugin implements ISecurityScannerPlugin {
  public name = "Out-of-Band SSRF Canary Auditor";
  public description = "Tests URL inputs and webhook callbacks for Server-Side Request Forgery (SSRF) using out-of-band correlation tokens.";

  public async execute(ctx: SecurityPluginContext): Promise<SecurityPluginExecutionResult> {
    const startTime = Date.now();
    const findings: ScanFindingInput[] = [];
    const logs: string[] = [];

    logs.push(`[SsrfOastPlugin] Initializing out-of-band SSRF canary auditor on ${ctx.targetUrl}`);

    if (ctx.mockMode) {
      const canary = OastManager.createCanaryToken("BLIND_SSRF", ctx.targetUrl);
      findings.push({
        title: "Blind Server-Side Request Forgery (SSRF) via Webhook Parameter",
        severity: "CRITICAL",
        cweId: "CWE-918",
        cvssScore: 8.6,
        affectedUrl: `${ctx.targetUrl}/api/webhook?url=${encodeURIComponent(canary.callbackUrl)}`,
        httpMethod: "POST",
        parameter: "url",
        description: "The application accepts arbitrary remote URLs in the 'url' parameter and triggers outbound HTTP requests without verifying private network or loopback boundaries.",
        proofOfConcept: `POST /api/webhook HTTP/1.1\nHost: target\nContent-Type: application/json\n\n{"url": "${canary.callbackUrl}"}\n\n[OAST Interaction Confirmed]: Inbound HTTP probe received from backend application server IP.`,
        remediation: "Validate all outbound destination targets with strict IP blocking: reject RFC 1918 private ranges, loopback addresses (127.0.0.0/8), cloud metadata endpoints (169.254.169.254), and carrier-grade NAT. Use an egress proxy or allowlist.",
      });

      return {
        pluginName: this.name,
        durationMs: Date.now() - startTime,
        findings,
        logs: [...logs, `[SsrfOastPlugin] Mock evaluation completed with 1 verified finding.`],
      };
    }

    let parsedTarget: URL;
    try {
      parsedTarget = new URL(/^https?:\/\//i.test(ctx.targetUrl) ? ctx.targetUrl : `https://${ctx.targetUrl}`);
    } catch {
      return { pluginName: this.name, durationMs: 0, findings: [], logs };
    }

    const endpointsToProbe = this.collectCandidateEndpoints(ctx.discoveredEndpoints, parsedTarget);
    for (const targetItem of endpointsToProbe.slice(0, 3)) {
      await this.probeEndpointCanary(targetItem, findings, logs);
    }

    return {
      pluginName: this.name,
      durationMs: Date.now() - startTime,
      findings,
      logs,
    };
  }

  private collectCandidateEndpoints(
    discoveredEndpoints: SecurityPluginContext["discoveredEndpoints"],
    parsedTarget: URL
  ): { url: string; param: string }[] {
    const candidateParams = ["url", "dest", "target", "redirect", "feed", "webhook", "callback", "fetch"];
    const endpointsToProbe: { url: string; param: string }[] = [];

    for (const ep of discoveredEndpoints ?? []) {
      const match = ep.parameterNames?.find((p) => candidateParams.includes(p.toLowerCase()));
      if (match) {
        endpointsToProbe.push({ url: ep.url, param: match });
      }
    }

    if (endpointsToProbe.length === 0) {
      endpointsToProbe.push({ url: parsedTarget.toString(), param: "url" });
    }
    return endpointsToProbe;
  }

  private async probeEndpointCanary(
    targetItem: { url: string; param: string },
    findings: ScanFindingInput[],
    logs: string[]
  ): Promise<void> {
    try {
      const canary = OastManager.createCanaryToken("BLIND_SSRF", targetItem.url);
      const probeUrl = new URL(targetItem.url);
      probeUrl.searchParams.set(targetItem.param, canary.callbackUrl);

      logs.push(`[SsrfOastPlugin] Dispatching OAST canary probe to ${probeUrl.pathname} (param: ${targetItem.param})...`);
      const probeRes = await safeScannerFetch(
        probeUrl.toString(),
        {
          method: "GET",
          headers: { "User-Agent": "Veydris-OAST-Auditor/1.0" },
        },
        3500
      ).catch(() => null);
      await probeRes?.body?.cancel().catch(() => {});

      const callbackStatus = OastManager.verifyCallback(canary.tokenId);
      if (!callbackStatus.verified) return;

      const firstInteraction = callbackStatus.interactions[0];
      findings.push({
        title: `Blind Server-Side Request Forgery via '${targetItem.param}' Parameter`,
        severity: "CRITICAL",
        cweId: "CWE-918",
        cvssScore: 8.6,
        affectedUrl: targetItem.url,
        httpMethod: "GET",
        parameter: targetItem.param,
        description: `Server triggered an outbound callback to OAST canary '${canary.tokenId}', proving blind SSRF execution.`,
        proofOfConcept: `Request URL: ${probeUrl.toString()}\nOAST Callback received from: ${firstInteraction?.remoteAddress || "backend"} at ${new Date(firstInteraction?.receivedAt || Date.now()).toISOString()}`,
        remediation: "Enforce egress network filtering and validate destination URLs using private/loopback IP validation.",
      });
      logs.push(`[SsrfOastPlugin] [CRITICAL] Out-of-band SSRF callback verified for token ${canary.tokenId}!`);
    } catch (err: unknown) {
      logs.push(`[SsrfOastPlugin] Probe note: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
}
