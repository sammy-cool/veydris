import { ISecurityScannerPlugin, SecurityPluginContext, SecurityPluginExecutionResult, ScanFindingInput } from "@/lib/domain/ports";
import { safeScannerFetch } from "@/lib/scanner/safeFetch";

export class SecurityHeadersPlugin implements ISecurityScannerPlugin {
  name = "Security Headers & CORS Auditor";
  description = "Audits HTTP response headers for missing HSTS, CSP, X-Frame-Options, and permissive CORS policies";

  async execute(ctx: SecurityPluginContext): Promise<SecurityPluginExecutionResult> {
    ctx.signal?.throwIfAborted();
    const start = Date.now();
    const findings: ScanFindingInput[] = [];
    const logs: string[] = [];

    logs.push(`[HeadersPlugin] Initiating security headers inspection for ${ctx.targetUrl}`);

    if (ctx.mockMode) {
      findings.push({
        title: "Missing Content-Security-Policy (CSP)",
        severity: "HIGH",
        cweId: "CWE-1021",
        cvssScore: 7.2,
        affectedUrl: ctx.targetUrl,
        httpMethod: "GET",
        description: "The application response is missing a Content-Security-Policy header, leaving it vulnerable to cross-site scripting (XSS) and data injection attacks.",
        proofOfConcept: `HTTP/1.1 200 OK\nContent-Type: text/html\n(Missing Content-Security-Policy header)`,
        remediation: "Implement a robust CSP header: `Content-Security-Policy: default-src 'self'; script-src 'self' 'nonce-...'; object-src 'none';`",
      });

      findings.push({
        title: "Missing Strict-Transport-Security (HSTS)",
        severity: "MEDIUM",
        cweId: "CWE-319",
        cvssScore: 5.4,
        affectedUrl: ctx.targetUrl,
        httpMethod: "GET",
        description: "HTTP Strict Transport Security (HSTS) is not configured, which permits SSL stripping and downgrade attacks.",
        proofOfConcept: `HTTP/1.1 200 OK\n(Missing Strict-Transport-Security header)`,
        remediation: "Add HSTS header with a minimum 1-year duration: `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`",
      });

      return {
        pluginName: this.name,
        durationMs: Date.now() - start,
        findings,
        logs: [...logs, `[HeadersPlugin] Audit completed with 2 findings detected`],
      };
    }

    try {
      const res = await this.fetchHeadersResponse(ctx.targetUrl, ctx.timeoutMs || 4000, ctx.signal);
      this.evaluateSecurityHeaders(ctx.targetUrl, res.headers, findings, logs);
      await res.body?.cancel().catch(() => {});
    } catch (err: unknown) {
      ctx.signal?.throwIfAborted();
      throw new Error(`Target unreachable during header audit: ${err instanceof Error ? err.message : String(err)}`, { cause: err });
    }

    return {
      pluginName: this.name,
      durationMs: Date.now() - start,
      findings,
      logs,
    };
  }

  private async fetchHeadersResponse(targetUrl: string, timeoutMs: number, signal?: AbortSignal): Promise<Response> {
    try {
      const headRes = await safeScannerFetch(
        targetUrl,
        {
          method: "HEAD",
          signal,
          headers: { "User-Agent": "Veydris-Security-Scanner/1.0" },
        },
        timeoutMs
      );
      if (headRes.status !== 405 && headRes.status !== 501) {
        return headRes;
      }
      await headRes.body?.cancel().catch(() => {});
    } catch {
      signal?.throwIfAborted();
      // Fallback to GET below
    }

    return safeScannerFetch(
      targetUrl,
      {
        method: "GET",
        signal,
        headers: { "User-Agent": "Veydris-Security-Scanner/1.0" },
      },
      timeoutMs
    );
  }

  private evaluateSecurityHeaders(
    targetUrl: string,
    headers: Headers,
    findings: ScanFindingInput[],
    logs: string[]
  ): void {
    if (targetUrl.toLowerCase().startsWith("http://")) {
      findings.push({
        title: "Insecure Plaintext HTTP Transport (Missing TLS)",
        severity: "HIGH",
        cweId: "CWE-319",
        cvssScore: 7.5,
        affectedUrl: targetUrl,
        httpMethod: "GET",
        description: "The target communicates over unencrypted plaintext HTTP, exposing all session tokens, cookies, and sensitive payloads to eavesdropping and Man-in-the-Middle (MitM) attacks.",
        proofOfConcept: `Request URL: ${targetUrl} (Scheme: http://)`,
        remediation: "Enforce HTTPS transport and configure 301 Permanent Redirects from HTTP to HTTPS.",
      });
      logs.push(`[HeadersPlugin] [WARN] Plaintext HTTP detected`);
    }

    if (!headers.get("content-security-policy")) {
      const headersDump = Array.from(headers.entries())
        .map(([k, v]) => `${k}: ${v}`)
        .join("\n");
      findings.push({
        title: "Missing Content-Security-Policy (CSP)",
        severity: "HIGH",
        cweId: "CWE-1021",
        cvssScore: 7.2,
        affectedUrl: targetUrl,
        httpMethod: "GET",
        description: "No Content-Security-Policy header detected in server response.",
        proofOfConcept: `Server response headers:\n${headersDump}`,
        remediation: "Configure `Content-Security-Policy: default-src 'self';`",
      });
    }

    if (targetUrl.toLowerCase().startsWith("https://") && !headers.get("strict-transport-security")) {
      findings.push({
        title: "Missing Strict-Transport-Security (HSTS)",
        severity: "MEDIUM",
        cweId: "CWE-319",
        cvssScore: 5.4,
        affectedUrl: targetUrl,
        httpMethod: "GET",
        description: "Strict-Transport-Security header not present.",
        proofOfConcept: "Missing Strict-Transport-Security in HTTP response.",
        remediation: "Configure `Strict-Transport-Security: max-age=31536000; includeSubDomains`",
      });
    }

    if (!headers.get("x-frame-options")) {
      findings.push({
        title: "Missing Anti-Clickjacking (X-Frame-Options)",
        severity: "LOW",
        cweId: "CWE-1021",
        cvssScore: 3.7,
        affectedUrl: targetUrl,
        httpMethod: "GET",
        description: "X-Frame-Options is missing, allowing the page to be framed by external origins.",
        proofOfConcept: "Missing X-Frame-Options in HTTP response.",
        remediation: "Set `X-Frame-Options: DENY` or `SAMEORIGIN`.",
      });
    }

    if (!headers.get("x-content-type-options")) {
      findings.push({
        title: "Missing MIME-Sniffing Defense (X-Content-Type-Options)",
        severity: "LOW",
        cweId: "CWE-16",
        cvssScore: 3.2,
        affectedUrl: targetUrl,
        httpMethod: "GET",
        description: "The X-Content-Type-Options: nosniff header is missing, allowing browsers to incorrectly sniff MIME types.",
        proofOfConcept: "Missing X-Content-Type-Options header.",
        remediation: "Add header: `X-Content-Type-Options: nosniff`",
      });
    }

    const poweredBy = headers.get("x-powered-by");
    if (poweredBy) {
      findings.push({
        title: "Framework Technology Disclosure (X-Powered-By)",
        severity: "LOW",
        cweId: "CWE-200",
        cvssScore: 3.0,
        affectedUrl: targetUrl,
        httpMethod: "GET",
        description: `The application discloses underlying backend technology via X-Powered-By: '${poweredBy}'.`,
        proofOfConcept: `X-Powered-By: ${poweredBy}`,
        remediation: "Remove the X-Powered-By header from HTTP responses (e.g. `app.disable('x-powered-by')` in Express).",
      });
    }

    const corsOrigin = headers.get("access-control-allow-origin");
    const corsCreds = headers.get("access-control-allow-credentials");
    if (corsOrigin === "*" && corsCreds?.toLowerCase() === "true") {
      findings.push({
        title: "Insecure CORS Wildcard with Credentials",
        severity: "CRITICAL",
        cweId: "CWE-942",
        cvssScore: 9.1,
        affectedUrl: targetUrl,
        httpMethod: "OPTIONS",
        description: "The application configures Access-Control-Allow-Origin: * alongside Access-Control-Allow-Credentials: true, enabling unauthorized cross-origin requests with user credentials.",
        proofOfConcept: `Access-Control-Allow-Origin: *\nAccess-Control-Allow-Credentials: true`,
        remediation: "Never combine wildcard origins with credentials. Explicitly whitelist trusted origins.",
      });
    }
  }
}
