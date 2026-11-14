import { lookup } from "node:dns/promises";
import net from "node:net";

function isPrivateIPv4(parts: number[]): boolean {
  if (parts.length !== 4 || parts.some(isNaN)) return true; // Malformed IPv4 treated as reserved
  const [p0, p1, p2] = parts;
  if (p0 === 0 || p0 === 10 || p0 === 127 || p0 >= 224) return true;
  if (p0 === 169 && p1 === 254) return true;
  if (p0 === 172 && p1 >= 16 && p1 <= 31) return true;
  if (p0 === 192 && p1 === 168) return true;
  if (p0 === 100 && p1 >= 64 && p1 <= 127) return true;
  if (p0 === 192 && p1 === 0 && p2 === 2) return true;
  if (p0 === 198 && p1 === 51 && p2 === 100) return true;
  if (p0 === 203 && p1 === 0 && p2 === 113) return true;
  return false;
}

function isPrivateIPv6(ip: string): boolean {
  const lower = ip.toLowerCase();
  const prefixes = ["::1", "::", "fe80:", "fc00:", "fd00:", "ff"];
  if (prefixes.some((prefix) => lower === prefix || lower.startsWith(prefix))) {
    return true;
  }
  // IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1)
  if (lower.startsWith("::ffff:")) {
    const v4Part = lower.replace("::ffff:", "");
    if (net.isIP(v4Part) === 4) {
      return isPrivateOrReservedIp(v4Part);
    }
  }
  return false;
}

/**
 * Checks if an IP address belongs to private, loopback, link-local, or reserved ranges.
 * If the input is NOT an IP address (e.g. a domain name), returns false.
 */
export function isPrivateOrReservedIp(ip: string): boolean {
  const ipVersion = net.isIP(ip);
  if (ipVersion === 4) {
    return isPrivateIPv4(ip.split(".").map(Number));
  }
  if (ipVersion === 6) {
    return isPrivateIPv6(ip);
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
