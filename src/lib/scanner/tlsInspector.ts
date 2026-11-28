import tls from "node:tls";
import http from "node:http";
import https from "node:https";
import { validateSsrfTarget } from "@/lib/security/ssrfValidator";

export interface TargetHealthProbeResult {
  sslStatus: "Valid" | "Expiring" | "Invalid" | "None" | "Unreachable";
  securityScore: number;
  certInfo?: {
    issuer?: string;
    validTo?: string;
    daysRemaining?: number;
    subject?: string;
    error?: string;
  };
  httpStatus?: number;
  serverBanner?: string;
  hstsEnforced?: boolean;
  responseTimeMs: number;
  ipAddress?: string;
}

function extractCertString(val: string | string[] | undefined): string | undefined {
  if (!val) return undefined;
  if (Array.isArray(val)) return val[0];
  return String(val);
}

function resolvePort(portStr: string, isHttps: boolean): number {
  if (portStr) {
    return parseInt(portStr, 10);
  }
  return isHttps ? 443 : 80;
}

/**
 * Automatically inspects live SSL/TLS certificate validity and HTTP endpoint reachability.
 */
export async function inspectTargetTlsAndHealth(urlStr: string): Promise<TargetHealthProbeResult> {
  const startTime = Date.now();
  let formattedUrl = urlStr.trim();
  if (!formattedUrl.startsWith("http://") && !formattedUrl.startsWith("https://")) {
    formattedUrl = `https://${formattedUrl}`;
  }

  let parsed: URL;
  try {
    parsed = new URL(formattedUrl);
  } catch {
    return {
      sslStatus: "Unreachable",
      securityScore: 40,
      responseTimeMs: 0,
    };
  }

  const ssrfCheck = await validateSsrfTarget(formattedUrl);
  if (!ssrfCheck.valid) {
    return {
      sslStatus: "Unreachable",
      securityScore: 40,
      responseTimeMs: Date.now() - startTime,
    };
  }

  const isHttps = parsed.protocol === "https:";
  const host = parsed.hostname;
  const port = resolvePort(parsed.port, isHttps);

  if (!isHttps) {
    const httpProbe = await probeHttpStatus(parsed, false);
    return {
      sslStatus: "None",
      securityScore: 65,
      httpStatus: httpProbe.status,
      serverBanner: httpProbe.server,
      hstsEnforced: false,
      responseTimeMs: Date.now() - startTime,
    };
  }

  // 1. Perform TLS Certificate Handshake (prefer IPv4 to avoid IPv6 blackhole stalls, fallback cleanly)
  let tlsResult = await performTlsHandshake(port, host, host.includes(":") ? undefined : 4);
  if (tlsResult.sslStatus === "Unreachable" && !host.includes(":")) {
    const dualStackFallback = await performTlsHandshake(port, host, undefined);
    if (dualStackFallback.sslStatus !== "Unreachable") {
      tlsResult = dualStackFallback;
    }
  }

  if (tlsResult.sslStatus === "Unreachable") {
    return {
      sslStatus: "Unreachable",
      securityScore: tlsResult.securityScore,
      responseTimeMs: Date.now() - startTime,
    };
  }

  // 2. Perform lightweight HTTP reachability probe
  const httpProbe = await probeHttpStatus(parsed, true);

  let finalScore = tlsResult.securityScore;
  if (tlsResult.sslStatus === "Valid" && !httpProbe.hsts) {
    finalScore = Math.max(70, finalScore - 10); // Deduct for missing HSTS
  }

  return {
    sslStatus: tlsResult.sslStatus,
    securityScore: finalScore,
    certInfo: tlsResult.certInfo,
    httpStatus: httpProbe.status,
    serverBanner: httpProbe.server,
    hstsEnforced: httpProbe.hsts,
    responseTimeMs: Date.now() - startTime,
  };
}

function performTlsHandshake(
  port: number,
  host: string,
  family?: 4 | 6
): Promise<{
  sslStatus: "Valid" | "Expiring" | "Invalid" | "Unreachable";
  certInfo?: TargetHealthProbeResult["certInfo"];
  securityScore: number;
}> {
  return new Promise((resolve) => {
    let resolved = false;
    // Intentionally inspect raw peer certificate to audit certificate validity, expiration, and cipher suites
    // eslint-disable-next-line sonarjs/unverified-certificate, sonarjs/unverified-hostname
    const socket = tls.connect(
      port,
      host,
      {
        servername: host,
        rejectUnauthorized: false,
        timeout: 4500,
        ...(family ? { family } : {}),
      },
      () => {
        if (resolved) return;
        resolved = true;
        try {
          const cert = socket.getPeerCertificate();
          const isAuthorized = socket.authorized;
          const authError = socket.authorizationError;

          if (!isAuthorized) {
            socket.end();
            return resolve({
              sslStatus: "Invalid",
              securityScore: 45,
              certInfo: {
                issuer: typeof cert.issuer === "object" ? extractCertString(cert.issuer?.O || cert.issuer?.CN) : undefined,
                validTo: cert.valid_to,
                subject: typeof cert.subject === "object" ? extractCertString(cert.subject?.CN) : undefined,
                error: authError ? String(authError) : "Untrusted or invalid certificate chain",
              },
            });
          }

          const validTo = cert.valid_to ? new Date(cert.valid_to) : null;
          const daysRemaining = validTo
            ? Math.round((validTo.getTime() - Date.now()) / (1000 * 60 * 60 * 24))
            : 0;

          let sslStatus: "Valid" | "Expiring" | "Invalid" = "Valid";
          let score = 100;

          if (daysRemaining <= 0) {
            sslStatus = "Invalid";
            score = 50;
          } else if (daysRemaining <= 30) {
            sslStatus = "Expiring";
            score = 80;
          }

          socket.end();
          resolve({
            sslStatus,
            securityScore: score,
            certInfo: {
              issuer: typeof cert.issuer === "object" ? extractCertString(cert.issuer?.O || cert.issuer?.CN) : undefined,
              validTo: cert.valid_to,
              daysRemaining,
              subject: typeof cert.subject === "object" ? extractCertString(cert.subject?.CN) : undefined,
            },
          });
        } catch (e: unknown) {
          socket.destroy();
          resolve({
            sslStatus: "Invalid",
            securityScore: 45,
            certInfo: { error: e instanceof Error ? e.message : String(e) },
          });
        }
      }
    );

    socket.on("error", (err: NodeJS.ErrnoException) => {
      if (resolved) return;
      resolved = true;
      socket.destroy();
      const code = err.code || "";
      if (code === "ENOTFOUND" || code === "EAI_AGAIN" || code === "ETIMEDOUT" || code === "ECONNREFUSED") {
        resolve({ sslStatus: "Unreachable", securityScore: 35 });
      } else {
        resolve({
          sslStatus: "Invalid",
          securityScore: 45,
          certInfo: { error: err.message },
        });
      }
    });

    socket.on("timeout", () => {
      if (resolved) return;
      resolved = true;
      socket.destroy();
      resolve({ sslStatus: "Unreachable", securityScore: 35 });
    });
  });
}

async function probeHttpStatus(
  parsedUrl: URL,
  isHttps: boolean
): Promise<{ status?: number; server?: string; hsts: boolean }> {
  return new Promise((resolve) => {
    const client = isHttps ? https : http;
    const isIpv6Literal = parsedUrl.hostname.includes(":");
    const req = client.request(
      parsedUrl,
      {
        method: "HEAD",
        timeout: 3000,
        ...(isIpv6Literal ? {} : { family: 4 }),
        headers: {
          "User-Agent": "Veydris-Security-Inspector/1.0",
        },
      },
      (res) => {
        const hsts = Boolean(res.headers["strict-transport-security"]);
        const server = (Array.isArray(res.headers["server"])
          ? res.headers["server"][0]
          : res.headers["server"]) as string | undefined;
        res.resume();
        resolve({ status: res.statusCode, server, hsts });
      }
    );

    req.on("error", () => resolve({ hsts: false }));
    req.on("timeout", () => {
      req.destroy();
      resolve({ hsts: false });
    });
    req.end();
  });
}
