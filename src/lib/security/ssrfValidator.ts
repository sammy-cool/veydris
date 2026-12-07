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
  if (p0 === 192 && p1 === 0 && p2 === 0) return true; // IETF Protocol Assignments (192.0.0.0/24)
  if (p0 === 192 && p1 === 0 && p2 === 2) return true;
  if (p0 === 198 && (p1 === 18 || p1 === 19)) return true; // Benchmarking (198.18.0.0/15)
  if (p0 === 198 && p1 === 51 && p2 === 100) return true;
  if (p0 === 203 && p1 === 0 && p2 === 113) return true;
  return false;
}

function parseIPv6ToBigInt(rawIp: string): bigint | null {
  const ip = rawIp.split("%")[0].toLowerCase();
  if (!ip) return null;

  // Handle embedded IPv4 suffix (e.g. ::ffff:127.0.0.1 or 0:0:0:0:0:ffff:127.0.0.1)
  const lastColon = ip.lastIndexOf(":");
  let normalized = ip;
  if (lastColon !== -1 && ip.slice(lastColon + 1).includes(".")) {
    const v4Str = ip.slice(lastColon + 1);
    if (net.isIP(v4Str) !== 4) return null;
    const v4Parts = v4Str.split(".").map(Number);
    const hi = ((v4Parts[0] << 8) | v4Parts[1]).toString(16);
    const lo = ((v4Parts[2] << 8) | v4Parts[3]).toString(16);
    normalized = `${ip.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const dblParts = normalized.split("::");
  if (dblParts.length > 2) return null;

  const head = dblParts[0] ? dblParts[0].split(":").filter(Boolean) : [];
  const tail = dblParts.length === 2 && dblParts[1] ? dblParts[1].split(":").filter(Boolean) : [];
  const missing = 8 - (head.length + tail.length);
  if (dblParts.length === 1 && head.length !== 8) return null;
  if (dblParts.length === 2 && missing < 0) return null;

  const groups = [
    ...head,
    ...(dblParts.length === 2 ? Array<string>(missing).fill("0") : []),
    ...tail,
  ];
  if (groups.length !== 8) return null;

  let result = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    result = (result << 16n) | BigInt(Number.parseInt(g, 16));
  }
  return result;
}

function isPrivateIPv6(ip: string): boolean {
  const addr = parseIPv6ToBigInt(ip);
  if (addr === null) return true;

  // ::/128 (unspecified) and ::1/128 (loopback)
  if (addr === 0n || addr === 1n) return true;

  // ::ffff:0:0/96 (IPv4-mapped IPv6)
  const v4MappedPrefix = 0x00000000000000000000ffff00000000n;
  const v4MappedMask = 0xffffffffffffffffffffffff00000000n;
  if ((addr & v4MappedMask) === v4MappedPrefix) {
    const v4Val = Number(addr & 0xffffffffn);
    const parts = [
      (v4Val >>> 24) & 0xff,
      (v4Val >>> 16) & 0xff,
      (v4Val >>> 8) & 0xff,
      v4Val & 0xff,
    ];
    return isPrivateIPv4(parts);
  }

  // ::/96 (Deprecated IPv4-compatible IPv6 addresses e.g. ::127.0.0.1)
  if ((addr >> 32n) === 0n) {
    const v4Val = Number(addr & 0xffffffffn);
    const parts = [
      (v4Val >>> 24) & 0xff,
      (v4Val >>> 16) & 0xff,
      (v4Val >>> 8) & 0xff,
      v4Val & 0xff,
    ];
    return isPrivateIPv4(parts);
  }

  const top16 = Number((addr >> 112n) & 0xffffn);
  // fc00::/7 (Unique Local Addresses: fc00..fdff)
  if ((top16 & 0xfe00) === 0xfc00) return true;
  // fe80::/10 (Link-Local: fe80..febf)
  if ((top16 & 0xffc0) === 0xfe80) return true;
  // ff00::/8 (Multicast)
  if ((top16 & 0xff00) === 0xff00) return true;
  // 2002::/16 (6to4 tunneling)
  if (top16 === 0x2002) return true;
  // 2001::/32 (Teredo tunneling) & 2001:db8::/32 (Documentation)
  const top32 = Number((addr >> 96n) & 0xffffffffn);
  if (top32 === 0x20010000 || top32 === 0x20010db8) return true;
  // 100::/64 (Discard-Only)
  if ((addr >> 64n) === 0x0100000000000000n) return true;
  // 64:ff9b::/96 (NAT64) & 64:ff9b:1::/48 (Local-Use NAT64)
  if ((addr >> 32n) === 0x0064ff9b0000000000000000n) return true;
  if ((addr >> 80n) === 0x0064ff9b0001n) return true;

  return false;
}

/**
 * Checks if an IP address belongs to private, loopback, link-local, or reserved ranges.
 * If the input is NOT an IP address (e.g. a domain name), returns false.
 */
export function isPrivateOrReservedIp(ip: string): boolean {
  const cleanIp = ip.replace(/^\[|\]$/g, "");
  const ipVersion = net.isIP(cleanIp);
  if (ipVersion === 4) {
    return isPrivateIPv4(cleanIp.split(".").map(Number));
  }
  if (ipVersion === 6) {
    return isPrivateIPv6(cleanIp);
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

    const hostname = parsed.hostname.replace(/^\[|\]$/g, "");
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

    // Domain name: Resolve all DNS records with timeout to prevent DNS rebinding / dual-stack bypass
    let dnsTimer: ReturnType<typeof setTimeout> | undefined;
    try {
      const addresses = await Promise.race([
        lookup(hostname, { all: true }),
        new Promise<never>((_, reject) => {
          dnsTimer = setTimeout(() => reject(new Error("DNS lookup timed out")), 3000);
        }),
      ]);
      if (!addresses || addresses.length === 0) {
        return { valid: false, error: `DNS resolution returned no records for ${hostname}.` };
      }
      for (const entry of addresses) {
        if (isPrivateOrReservedIp(entry.address)) {
          return {
            valid: false,
            resolvedIp: entry.address,
            error: `Domain ${hostname} resolves to private/reserved IP (${entry.address}), which is blocked.`,
          };
        }
      }
      return { valid: true, resolvedIp: addresses[0].address };
    } catch (dnsErr: unknown) {
      const msg = dnsErr instanceof Error ? dnsErr.message : String(dnsErr);
      return { valid: false, error: `DNS resolution failed for host ${hostname}: ${msg}` };
    } finally {
      if (dnsTimer) clearTimeout(dnsTimer);
    }
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return { valid: false, error: `Invalid URL: ${msg}` };
  }
}
