import tls from "node:tls";
import http from "node:http";
import https from "node:https";
import net from "node:net";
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
  const host = parsed.hostname.replace(/^\[|\]$/g, "");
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
  if (tlsResult.sslStatus === "Valid" && httpProbe.hsts === false) {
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

type TlsHandshakeResult = {
  sslStatus: "Valid" | "Expiring" | "Invalid" | "Unreachable";
  certInfo?: TargetHealthProbeResult["certInfo"];
  securityScore: number;
};

function evaluateConnectedCert(socket: tls.TLSSocket): TlsHandshakeResult {
  const cert = socket.getPeerCertificate();
  const issuer = typeof cert.issuer === "object" ? extractCertString(cert.issuer?.O || cert.issuer?.CN) : undefined;
  const subject = typeof cert.subject === "object" ? extractCertString(cert.subject?.CN) : undefined;

  if (!socket.authorized) {
    return {
      sslStatus: "Invalid",
      securityScore: 45,
      certInfo: {
        issuer,
        validTo: cert.valid_to,
        subject,
        error: socket.authorizationError ? String(socket.authorizationError) : "Untrusted or invalid certificate chain",
      },
    };
  }

  const validTo = cert.valid_to ? new Date(cert.valid_to) : null;
  const validMs = validTo?.getTime() ?? Number.NaN;
  const remainingMs = validMs - Date.now();
  const daysRemaining = Number.isFinite(remainingMs)
    ? Math.ceil(remainingMs / (1000 * 60 * 60 * 24))
    : -1;

  let sslStatus: "Valid" | "Expiring" | "Invalid" = "Valid";
  let securityScore = 100;
  if (daysRemaining <= 0) {
    sslStatus = "Invalid";
    securityScore = 50;
  } else if (daysRemaining <= 30) {
    sslStatus = "Expiring";
    securityScore = 80;
  }

  return {
    sslStatus,
    securityScore,
    certInfo: {
      issuer,
      validTo: cert.valid_to,
      daysRemaining,
      subject,
    },
  };
}

function performTlsHandshake(
  port: number,
  host: string,
  family?: 4 | 6
): Promise<TlsHandshakeResult> {
  return new Promise((resolve) => {
    let resolved = false;
    // Intentionally inspect raw peer certificate to audit certificate validity, expiration, and cipher suites
    // eslint-disable-next-line sonarjs/unverified-certificate, sonarjs/unverified-hostname
    const socket = tls.connect(
      port,
      host,
      {
        ...(net.isIP(host) === 0 ? { servername: host } : {}),
        rejectUnauthorized: false,
        timeout: 4500,
        ...(family ? { family } : {}),
      },
      () => {
        if (resolved) return;
        resolved = true;
        try {
          const evaluated = evaluateConnectedCert(socket);
          socket.end();
          resolve(evaluated);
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
): Promise<{ status?: number; server?: string; hsts?: boolean }> {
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
        const rawServer = res.headers["server"];
        const server = Array.isArray(rawServer) ? rawServer[0] : rawServer;
        res.resume();
        resolve({ status: res.statusCode, server, hsts });
      }
    );

    req.on("error", () => resolve({}));
    req.on("timeout", () => {
      req.destroy();
      resolve({});
    });
    req.end();
  });
}
