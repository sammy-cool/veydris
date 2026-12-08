import {
  ISecurityScannerPlugin,
  SecurityPluginContext,
  SecurityPluginExecutionResult,
  ScanFindingInput,
} from "@/lib/domain/ports";
import crypto from "node:crypto";
import http from "node:http";
import https from "node:https";
import { validateSsrfTarget } from "@/lib/security/ssrfValidator";

async function probeWebSocketUpgradeStatus(targetUrl: string, timeoutMs = 2500): Promise<number | null> {
  const ssrfCheck = await validateSsrfTarget(targetUrl);
  if (!ssrfCheck.valid) {
    throw new Error(`SSRF Security Violation: ${ssrfCheck.error}`);
  }
  const parsed = new URL(targetUrl);
  const wsKey = crypto.randomBytes(16).toString("base64");
  const mod = parsed.protocol === "https:" ? https : http;

  return new Promise((resolve) => {
    let settled = false;
    const finish = (code: number | null) => {
      if (settled) return;
      settled = true;
      resolve(code);
    };

    const req = mod.request(
      targetUrl,
      {
        method: "GET",
        timeout: timeoutMs,
        headers: {
          "Upgrade": "websocket",
          "Connection": "Upgrade",
          "Sec-WebSocket-Key": wsKey,
          "Sec-WebSocket-Version": "13",
          "Origin": "https://attacker-origin.veydris.test",
          "User-Agent": "Veydris-WebSocket-Audit/1.0",
        },
      },
      (res) => {
        res.resume();
        finish(res.statusCode ?? null);
      }
    );

    req.on("upgrade", (res, socket) => {
      socket.destroy();
      finish(res.statusCode ?? 101);
    });
    req.on("timeout", () => {
      req.destroy();
      finish(null);
    });
    req.on("error", () => finish(null));
    req.end();
  });
}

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
      const normalizedWithScheme = /^https?:\/\//i.test(httpNormalized)
        ? httpNormalized
        : `https://${httpNormalized}`;
      parsedTarget = new URL(normalizedWithScheme);
    } catch {
      return { pluginName: this.name, durationMs: 0, findings: [], logs };
    }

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

    const candidatePaths = ["/ws", "/socket.io/?EIO=4&transport=websocket", "/cable"];
    for (const wsPath of candidatePaths) {
      try {
        const testUrl = new URL(wsPath, parsedTarget.origin).toString();
        const status = await probeWebSocketUpgradeStatus(testUrl, 2500);
        if (status === 101) {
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
          break;
        }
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
