import { resolve4, resolveCname } from "node:dns/promises";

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
    let hostname = urlOrHostname;
    if (urlOrHostname.includes("://")) {
      hostname = new URL(urlOrHostname).hostname;
    }
    // Remove port if present
    hostname = hostname.split(":")[0];
    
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

  const probeSubdomain = async (sub: string): Promise<DiscoveredSubdomain | null> => {
    const fqdn = `${sub}.${domain}`;
    const startTime = Date.now();

    let ipAddresses: string[] = [];
    let cnames: string[] = [];

    // Parallel DNS resolution
    const [aResult, cnameResult] = await Promise.allSettled([
      resolve4(fqdn),
      resolveCname(fqdn),
    ]);

    if (aResult.status === "fulfilled" && aResult.value.length > 0) {
      ipAddresses = aResult.value;
    }

    if (cnameResult.status === "fulfilled" && cnameResult.value.length > 0) {
      cnames = cnameResult.value;
    }

    // If neither A nor CNAME resolved, it's not active
    if (ipAddresses.length === 0 && cnames.length === 0) {
      return null;
    }

    // Active HTTP probe to check responsiveness & server header
    let isAlive = true;
    let httpStatus: number | undefined;
    let server: string | undefined;

    try {
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 2500);

      const res = await fetch(`https://${fqdn}`, {
        method: "GET",
        signal: controller.signal,
        headers: { "User-Agent": "Veydris-Asset-Discovery/1.0" },
      }).catch(async () => {
        // Fallback to HTTP if HTTPS fails
        return await fetch(`http://${fqdn}`, {
          method: "GET",
          signal: controller.signal,
          headers: { "User-Agent": "Veydris-Asset-Discovery/1.0" },
        }).catch(() => null);
      });

      clearTimeout(timeoutId);

      if (res) {
        httpStatus = res.status;
        server = res.headers.get("server") || undefined;
      }
    } catch {
      // DNS resolved but HTTP timed out or refused
    }

    return {
      subdomain: sub,
      fqdn,
      ipAddresses,
      cnames,
      isAlive,
      httpStatus,
      server,
      responseTimeMs: Date.now() - startTime,
    };
  };

  const results = await Promise.allSettled(wordlist.map(probeSubdomain));

  for (const r of results) {
    if (r.status === "fulfilled" && r.value !== null) {
      discovered.push(r.value);
    }
  }

  return discovered.sort((a, b) => a.fqdn.localeCompare(b.fqdn));
}
