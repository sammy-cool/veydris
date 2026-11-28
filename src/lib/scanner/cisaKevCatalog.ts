export interface CisaKevEntry {
  cveID: string;
  vendorProject: string;
  product: string;
  vulnerabilityName: string;
  dateAdded: string;
  dueDate: string;
  knownRansomwareCampaignUse: string;
}

const OFFLINE_KEV_CATALOG: Record<string, CisaKevEntry> = {
  "CVE-2023-44487": {
    cveID: "CVE-2023-44487",
    vendorProject: "IETF / Multiple",
    product: "HTTP/2 Protocol (golang.org/x/net, Nginx, Envoy)",
    vulnerabilityName: "HTTP/2 Rapid Reset Attack Denial-of-Service Vulnerability",
    dateAdded: "2023-10-10",
    dueDate: "2023-10-31",
    knownRansomwareCampaignUse: "Unknown",
  },
  "CVE-2025-29927": {
    cveID: "CVE-2025-29927",
    vendorProject: "Vercel",
    product: "Next.js",
    vulnerabilityName: "Next.js Middleware Authorization Bypass Vulnerability",
    dateAdded: "2025-03-24",
    dueDate: "2025-04-14",
    knownRansomwareCampaignUse: "Unknown",
  },
  "CVE-2021-44228": {
    cveID: "CVE-2021-44228",
    vendorProject: "Apache",
    product: "Log4j2",
    vulnerabilityName: "Apache Log4j2 Remote Code Execution Vulnerability (Log4Shell)",
    dateAdded: "2021-12-10",
    dueDate: "2021-12-24",
    knownRansomwareCampaignUse: "Known",
  },
  "CVE-2021-44906": {
    cveID: "CVE-2021-44906",
    vendorProject: "Minimist",
    product: "minimist",
    vulnerabilityName: "Minimist Prototype Pollution Vulnerability",
    dateAdded: "2022-03-25",
    dueDate: "2022-04-15",
    knownRansomwareCampaignUse: "Unknown",
  },
  "CVE-2020-14343": {
    cveID: "CVE-2020-14343",
    vendorProject: "PyYAML",
    product: "PyYAML",
    vulnerabilityName: "PyYAML Arbitrary Code Execution via yaml.load()",
    dateAdded: "2021-11-03",
    dueDate: "2022-05-03",
    knownRansomwareCampaignUse: "Unknown",
  },
};

let liveKevCache: { loadedAt: number; entries: Map<string, CisaKevEntry> } | null = null;
const KEV_CACHE_TTL_MS = 60 * 60 * 1000;

/**
 * Checks whether a CVE ID is listed in the CISA Known Exploited Vulnerabilities (KEV) catalog.
 */
export function lookupCisaKevOffline(cveId?: string | null): CisaKevEntry | null {
  if (!cveId) return null;
  const normalized = cveId.trim().toUpperCase();
  if (liveKevCache?.entries.has(normalized)) {
    return liveKevCache.entries.get(normalized) || null;
  }
  return OFFLINE_KEV_CATALOG[normalized] || null;
}

/**
 * Refreshes the in-memory CISA KEV catalog from CISA's free public JSON feed (graceful offline fallback).
 */
export async function refreshCisaKevCatalog(): Promise<{ loaded: boolean; count: number }> {
  if (liveKevCache && Date.now() - liveKevCache.loadedAt < KEV_CACHE_TTL_MS) {
    return { loaded: true, count: liveKevCache.entries.size };
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5000);
  try {
    const res = await fetch(
      "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
      { signal: controller.signal }
    );
    if (!res.ok) {
      return { loaded: false, count: Object.keys(OFFLINE_KEV_CATALOG).length };
    }
    const data = (await res.json()) as { vulnerabilities?: CisaKevEntry[] };
    const map = new Map<string, CisaKevEntry>();
    for (const v of data.vulnerabilities || []) {
      if (v.cveID) map.set(v.cveID.toUpperCase(), v);
    }
    liveKevCache = { loadedAt: Date.now(), entries: map };
    return { loaded: true, count: map.size };
  } catch {
    return { loaded: false, count: Object.keys(OFFLINE_KEV_CATALOG).length };
  } finally {
    clearTimeout(timer);
  }
}
