import { lookup } from "node:dns/promises";
import net from "node:net";

/**
 * Checks if an IP address belongs to private, loopback, link-local, or reserved ranges.
 * If the input is NOT an IP address (e.g. a domain name), returns false.
 */
export function isPrivateOrReservedIp(ip: string): boolean {
  const ipVersion = net.isIP(ip);
  if (ipVersion === 0) {
    return false;
  }

  // IPv4 check
  if (ipVersion === 4) {
    const parts = ip.split(".").map(Number);
    if (parts.length !== 4 || parts.some(isNaN)) return true; // Malformed IPv4 treated as reserved

    // 0.0.0.0/8 (Current network)
    if (parts[0] === 0) return true;
    // 10.0.0.0/8 (Private)
    if (parts[0] === 10) return true;
    // 127.0.0.0/8 (Loopback)
    if (parts[0] === 127) return true;
    // 169.254.0.0/16 (Link-local, AWS/GCP metadata)
    if (parts[0] === 169 && parts[1] === 254) return true;
    // 172.16.0.0/12 (Private: 172.16.0.0 – 172.31.255.255)
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
    // 192.168.0.0/16 (Private)
    if (parts[0] === 192 && parts[1] === 168) return true;
    // 100.64.0.0/10 (Shared Address Space / CGNAT)
    if (parts[0] === 100 && parts[1] >= 64 && parts[1] <= 127) return true;
    // 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 (Documentation / TEST-NET)
    if (parts[0] === 192 && parts[1] === 0 && parts[2] === 2) return true;
    if (parts[0] === 198 && parts[1] === 51 && parts[2] === 100) return true;
    if (parts[0] === 203 && parts[1] === 0 && parts[2] === 113) return true;
    // 224.0.0.0/4 (Multicast) and 240.0.0.0/4 (Reserved)
    if (parts[0] >= 224) return true;
  }

  // IPv6 check
  if (ipVersion === 6) {
    const lower = ip.toLowerCase();
    if (
      lower === "::1" ||
      lower === "::" ||
      lower.startsWith("fe80:") || // Link-local
      lower.startsWith("fc00:") || // Unique local
      lower.startsWith("fd00:") || // Unique local
      lower.startsWith("ff")       // Multicast
    ) {
      return true;
    }
    // IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1)
    if (lower.startsWith("::ffff:")) {
      const v4Part = lower.replace("::ffff:", "");
      if (net.isIP(v4Part) === 4) {
        return isPrivateOrReservedIp(v4Part);
      }
    }
  }

  return false;
}

export interface SsrfValidationResult {
  valid: boolean;
  resolvedIp?: string;
  error?: string;
}

/**
 * Validates a target URL against SSRF attacks before making network requests.
 */
export async function validateSsrfTarget(urlStr: string): Promise<SsrfValidationResult> {
  try {
    let normalized = urlStr.trim();
    if (!normalized.startsWith("http://") && !normalized.startsWith("https://")) {
      normalized = `https://${normalized}`;
    }
    const parsed = new URL(normalized);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return { valid: false, error: "Only http and https protocols are permitted." };
    }

    const hostname = parsed.hostname;
    if (!hostname) {
      return { valid: false, error: "Missing hostname." };
    }

    const lowerHost = hostname.toLowerCase();
    if (
      lowerHost === "localhost" ||
      lowerHost.endsWith(".localhost") ||
      lowerHost.endsWith(".local") ||
      lowerHost.endsWith(".internal") ||
      lowerHost.endsWith(".lan") ||
      lowerHost.endsWith(".home.arpa")
    ) {
      return { valid: false, error: "Access to localhost and internal domain suffixes is prohibited." };
    }

    // Direct IP literal check
    if (net.isIP(hostname) !== 0) {
      if (isPrivateOrReservedIp(hostname)) {
        return { valid: false, error: "Access to private or link-local IP addresses is strictly prohibited." };
      }
      return { valid: true, resolvedIp: hostname };
    }

    // Domain name: Resolve DNS and check resulting IP to prevent DNS rebinding
    try {
      const { address } = await lookup(hostname);
      if (isPrivateOrReservedIp(address)) {
        return {
          valid: false,
          resolvedIp: address,
          error: `Domain ${hostname} resolves to private/reserved IP (${address}), which is blocked.`,
        };
      }
      return { valid: true, resolvedIp: address };
    } catch (dnsErr: any) {
      return { valid: false, error: `DNS resolution failed for host ${hostname}: ${dnsErr.message}` };
    }
  } catch (err: any) {
    return { valid: false, error: `Invalid URL: ${err.message}` };
  }
}
