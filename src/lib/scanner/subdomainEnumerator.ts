import { resolve4, resolve6, resolveCname } from "node:dns/promises";
import { randomBytes } from "node:crypto";
import net from "node:net";
import { isPrivateOrReservedIp, validateSsrfTarget } from "@/lib/security/ssrfValidator";

export interface DiscoveredSubdomain {
  subdomain: string;
  fqdn: string;
  ipAddresses: string[];
  cnames: string[];
  isAlive: boolean;
  httpStatus?: number;
  server?: string;
  responseTimeMs?: number;
}

export const COMMON_SUBDOMAINS = [
  "api",
  "dev",
  "staging",
  "admin",
  "auth",
  "vpn",
  "mail",
  "portal",
  "test",
  "app",
  "dashboard",
  "billing",
  "docs",
  "status",
  "stage",
  "git",
  "internal",
  "corp",
  "sso",
  "beta",
  "demo",
  "cdn",
];

/**
 * Extracts apex domain from a URL or hostname
 */
export function extractDomain(urlOrHostname: string): string {
  try {
    let hostname = urlOrHostname.trim();
    if (urlOrHostname.includes("://")) {
      hostname = new URL(urlOrHostname).hostname;
    }
    // Strip brackets from IPv6 literals or port suffix from IPv4/hostnames
    const cleanHost = hostname.startsWith("[")
      ? hostname.replace(/^\[([^\]]+)\].*$/, "$1")
      : hostname.split(":")[0];

    // Preserve IP addresses untouched instead of truncating octets as TLD parts
    if (net.isIP(cleanHost) !== 0) {
      return cleanHost;
    }

    hostname = cleanHost;
    // Check known multi-part ccTLDs
    const parts = hostname.split(".");
    if (parts.length <= 2) return hostname;

    const twoPartTlds = [
      "co.uk", "gov.uk", "org.uk", "ac.uk",
      "co.in", "gov.in", "nic.in", "org.in", "edu.in", "net.in",
      "com.au", "net.au", "gov.au",
      "co.jp", "ne.jp",
      "com.br", "gov.br"
    ];

    const lastTwo = parts.slice(-2).join(".");
    if (twoPartTlds.includes(lastTwo.toLowerCase()) && parts.length > 2) {
      return parts.slice(-3).join(".");
    }

    return parts.slice(-2).join(".");
  } catch {
    return urlOrHostname;
  }
}

/**
 * Enumerate subdomains passively and actively via parallel DNS resolution & HTTP probe
 */
export async function enumerateSubdomains(
  targetDomain: string,
  wordlist: string[] = COMMON_SUBDOMAINS
): Promise<DiscoveredSubdomain[]> {
  const domain = extractDomain(targetDomain);
  const discovered: DiscoveredSubdomain[] = [];

  // Guard against IPs, localhost, or invalid domains
  if (
    !domain ||
    domain === "localhost" ||
    domain.endsWith(".localhost") ||
    domain.endsWith(".local") ||
    domain.endsWith(".internal") ||
    domain.endsWith(".lan") ||
    domain.endsWith(".home.arpa") ||
    net.isIP(domain) !== 0 ||
    isPrivateOrReservedIp(domain) ||
    domain.includes(":")
  ) {
    return [];
  }

  const withDnsTimeout = async <T>(p: Promise<T>, ms = 3000): Promise<T> => {
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      return await Promise.race([
        p,
        new Promise<never>((_, reject) => {
          timer = setTimeout(() => reject(new Error("DNS timeout")), ms);
        }),
      ]);
    } finally {
      if (timer) clearTimeout(timer);
    }
  };

  // Baseline Wildcard DNS resolution probe
  const wildcardIps = new Set<string>();
  try {
    const canaryHost = `vyd-wildcard-${randomBytes(3).toString("hex")}.${domain}`;
    const [canaryA, canaryAAAA] = await Promise.allSettled([
      withDnsTimeout(resolve4(canaryHost)),
      withDnsTimeout(resolve6(canaryHost)),
    ]);
    if (canaryA.status === "fulfilled") {
      canaryA.value.forEach((ip) => wildcardIps.add(ip));
    }
    if (canaryAAAA.status === "fulfilled") {
      canaryAAAA.value.forEach((ip) => wildcardIps.add(ip));
    }
  } catch {
    // Non-wildcard
  }

  const resolveSubdomainRecords = async (
    fqdn: string
  ): Promise<{ ipAddresses: string[]; cnames: string[] }> => {
    const ipAddresses: string[] = [];
    const cnames: string[] = [];
    const [aResult, aaaaResult, cnameResult] = await Promise.allSettled([
      withDnsTimeout(resolve4(fqdn)),
      withDnsTimeout(resolve6(fqdn)),
      withDnsTimeout(resolveCname(fqdn)),
    ]);

    if (aResult.status === "fulfilled" && aResult.value.length > 0) {
      ipAddresses.push(...aResult.value);
    }
    if (aaaaResult.status === "fulfilled" && aaaaResult.value.length > 0) {
      ipAddresses.push(...aaaaResult.value);
    }
    if (cnameResult.status === "fulfilled" && cnameResult.value.length > 0) {
      cnames.push(...cnameResult.value);
    }
    return { ipAddresses, cnames };
  };

  const probeSubdomainHttp = async (
    fqdn: string
  ): Promise<{ httpStatus?: number; server?: string }> => {
    const fetchSub = async (protocol: "https" | "http"): Promise<Response | null> => {
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 2500);
      try {
        return await fetch(`${protocol}://${fqdn}`, {
          method: "GET",
          signal: controller.signal,
          redirect: "manual",
          headers: { "User-Agent": "Veydris-Asset-Discovery/1.0" },
        });
      } catch {
        return null;
      } finally {
        clearTimeout(timeoutId);
      }
    };

    try {
      const res = (await fetchSub("https")) ?? (await fetchSub("http"));
      if (!res) return {};
      const httpStatus = res.status;
      const server = res.headers.get("server") || undefined;
      await res.body?.cancel().catch(() => {});
      return { httpStatus, server };
    } catch {
      return {};
    }
  };

  const probeSubdomain = async (sub: string): Promise<DiscoveredSubdomain | null> => {
    if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(sub)) {
      return null;
    }
    const fqdn = `${sub}.${domain}`;
    const startTime = Date.now();

    const resolved = await resolveSubdomainRecords(fqdn);
    const cnames = resolved.cnames;
    const ipAddresses = wildcardIps.size > 0
      ? resolved.ipAddresses.filter((ip) => !wildcardIps.has(ip))
      : resolved.ipAddresses;

    if (ipAddresses.length === 0 && cnames.length === 0) {
      return null;
    }

    // SSRF Prevention: Verify both resolved IPs and CNAME targets before HTTP probing
    const ssrfHostCheck =
      ipAddresses.some((ip) => isPrivateOrReservedIp(ip))
        ? { valid: false }
        : await validateSsrfTarget(`https://${fqdn}`);

    if (!ssrfHostCheck.valid) {
      return {
        subdomain: sub,
        fqdn,
        ipAddresses,
        cnames,
        isAlive: false,
        responseTimeMs: Date.now() - startTime,
      };
    }

    const { httpStatus, server } = await probeSubdomainHttp(fqdn);

    return {
      subdomain: sub,
      fqdn,
      ipAddresses,
      cnames,
      isAlive: true,
      httpStatus,
      server,
      responseTimeMs: Date.now() - startTime,
    };
  };

  const CONCURRENCY = 8;
  for (let i = 0; i < wordlist.length; i += CONCURRENCY) {
    const batch = wordlist.slice(i, i + CONCURRENCY);
    const results = await Promise.allSettled(batch.map(probeSubdomain));
    for (const r of results) {
      if (r.status === "fulfilled" && r.value !== null) {
        discovered.push(r.value);
      }
    }
  }

  return discovered.sort((a, b) => a.fqdn.localeCompare(b.fqdn));
}
