import { lookup } from "node:dns/promises";

/**
 * Checks if an IP address belongs to private, loopback, link-local, or reserved ranges.
 */
export function isPrivateOrReservedIp(ip: string): boolean {
  // IPv4 check
  if (ip.includes(".")) {
    const parts = ip.split(".").map(Number);
    if (parts.length !== 4 || parts.some(isNaN)) return true;

    // 0.0.0.0/8 (Current network)
    if (parts[0] === 0) return true;
    // 10.0.0.0/8 (Private)
    if (parts[0] === 10) return true;
    // 127.0.0.0/8 (Loopback)
    if (parts[0] === 127) return true;
    // 169.254.0.0/16 (Link-local, AWS/GCP metadata)
    if (parts[0] === 169 && parts[1] === 254) return true;
    // 172.16.0.0/12 (Private)
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
    // 192.168.0.0/16 (Private)
    if (parts[0] === 192 && parts[1] === 168) return true;
    // 224.0.0.0/4 (Multicast)
    if (parts[0] >= 224) return true;
  }

  // IPv6 check
  const lower = ip.toLowerCase();
  if (lower === "::1" || lower === "::" || lower.startsWith("fe80:") || lower.startsWith("fc00:") || lower.startsWith("fd00:")) {
    return true;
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
    const parsed = new URL(urlStr);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return { valid: false, error: "Only http and https protocols are permitted." };
    }

    const hostname = parsed.hostname;
    if (!hostname) {
      return { valid: false, error: "Missing hostname." };
    }

    if (
      hostname === "localhost" ||
      hostname.endsWith(".localhost") ||
      hostname.endsWith(".local") ||
      hostname.endsWith(".internal")
    ) {
      return { valid: false, error: "Access to localhost and internal domain suffixes is prohibited." };
    }

    // Direct IP check
    if (isPrivateOrReservedIp(hostname)) {
      return { valid: false, error: "Access to private or link-local IP addresses is strictly prohibited." };
    }

    // Resolve DNS and check resulting IP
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
      // If DNS resolution fails, allow if testing mock, otherwise return error
      return { valid: false, error: `DNS resolution failed for host ${hostname}: ${dnsErr.message}` };
    }
  } catch (err: any) {
    return { valid: false, error: `Invalid URL: ${err.message}` };
  }
}
