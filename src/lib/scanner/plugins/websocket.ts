import {
  ISecurityScannerPlugin,
  SecurityPluginContext,
  SecurityPluginExecutionResult,
  ScanFindingInput,
} from "@/lib/domain/ports";
import crypto from "node:crypto";
import { safeScannerFetch } from "@/lib/scanner/safeFetch";

export class WebSocketSecurityPlugin implements ISecurityScannerPlugin {
  public name = "WebSocket Security & CSWSH Auditor";
  public description = "Audits WebSocket endpoints for Cross-Site WebSocket Hijacking (CSWSH), unvalidated origins, and unencrypted transport.";

  public async execute(ctx: SecurityPluginContext): Promise<SecurityPluginExecutionResult> {
    const startTime = Date.now();
    const findings: ScanFindingInput[] = [];
    const logs: string[] = [];

    logs.push(`[WebSocketAuditor] Probing WebSocket security postures on ${ctx.targetUrl}`);

    if (ctx.mockMode) {
      findings.push({
        title: "Cross-Site WebSocket Hijacking (CSWSH) via Unvalidated Origin",
        severity: "HIGH",
        cweId: "CWE-1385",
        cvssScore: 8.2,
        affectedUrl: `${ctx.targetUrl}/ws`,
        httpMethod: "GET",
        description: "The WebSocket handshake accepts arbitrary cross-site Origin headers ('https://evil-attacker.com') without validating credentials or origin domain, permitting account hijacking.",
        proofOfConcept: "GET /ws HTTP/1.1\nHost: target\nUpgrade: websocket\nConnection: Upgrade\nOrigin: https://evil-attacker.com\n\nHTTP/1.1 101 Switching Protocols",
        remediation: "Validate the 'Origin' request header during WebSocket upgrade handshake against a strict whitelist of trusted application domains.",
      });

      return {
        pluginName: this.name,
        durationMs: Date.now() - startTime,
        findings,
        logs: [...logs, `[WebSocketAuditor] Mock evaluation complete with 1 finding.`],
      };
    }

    const rawTarget = ctx.targetUrl.trim();
    const isPlaintextWs = rawTarget.toLowerCase().startsWith("ws://");
    const httpNormalized = rawTarget.replace(/^ws(s?):\/\//i, "http$1://");

    let parsedTarget: URL;
    try {
      parsedTarget = new URL(httpNormalized.startsWith("http") ? httpNormalized : `https://${httpNormalized}`);
    } catch {
      return { pluginName: this.name, durationMs: 0, findings: [], logs };
    }

    // 1. Unencrypted ws:// protocol warning if target uses plaintext ws
    if (isPlaintextWs) {
      findings.push({
        title: "Insecure Cleartext WebSocket Transport (ws://)",
        severity: "MEDIUM",
        cweId: "CWE-319",
        cvssScore: 5.9,
        affectedUrl: ctx.targetUrl,
        httpMethod: "GET",
        description: "WebSocket connection uses unencrypted 'ws://' transport, allowing eavesdropping and message manipulation.",
        remediation: "Enforce TLS-encrypted WebSockets using 'wss://' scheme exclusively.",
      });
    }

    // 2. Active WebSocket Handshake Probe with Untrusted Origin
    const candidatePaths = ["/ws", "/socket.io/?EIO=4&transport=websocket", "/cable"];
    for (const wsPath of candidatePaths) {
      try {
        const testUrl = new URL(wsPath, parsedTarget.origin).toString();
        const wsKey = crypto.randomBytes(16).toString("base64");
        const res = await safeScannerFetch(
          testUrl,
          {
            method: "GET",
            headers: {
              "Upgrade": "websocket",
              "Connection": "Upgrade",
              "Sec-WebSocket-Key": wsKey,
              "Sec-WebSocket-Version": "13",
              "Origin": "https://attacker-origin.veydris.test",
              "User-Agent": "Veydris-WebSocket-Audit/1.0",
            },
          },
          2500
        ).catch(() => null);

        if (res && res.status === 101) {
          findings.push({
            title: "Cross-Site WebSocket Hijacking (CSWSH) via Unvalidated Origin",
            severity: "HIGH",
            cweId: "CWE-1385",
            cvssScore: 8.2,
            affectedUrl: testUrl,
            httpMethod: "GET",
            description: `The WebSocket endpoint at '${wsPath}' completed handshake upgrade (HTTP 101) despite receiving an unauthorized cross-site Origin header ('https://attacker-origin.veydris.test').`,
            proofOfConcept: `GET ${wsPath} HTTP/1.1\nOrigin: https://attacker-origin.veydris.test\nResponse: HTTP/1.1 101 Switching Protocols`,
            remediation: "Check and reject unexpected Origin headers during the HTTP upgrade handshake before switching protocols.",
          });
          logs.push(`[WebSocketAuditor] [ALERT] CSWSH origin vulnerability confirmed on ${wsPath}`);
          await res.body?.cancel().catch(() => {});
          break;
        }
        await res?.body?.cancel().catch(() => {});
      } catch (err: unknown) {
        logs.push(
          `[WebSocketAuditor] Probe error on ${wsPath}: ${err instanceof Error ? err.message : String(err)}`
        );
      }
    }

    logs.push(`[WebSocketAuditor] Completed audit with ${findings.length} findings.`);

    return {
      pluginName: this.name,
      durationMs: Date.now() - startTime,
      findings,
      logs,
    };
  }
}
