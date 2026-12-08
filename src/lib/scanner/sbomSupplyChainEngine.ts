import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { lookupCisaKevOffline } from "./cisaKevCatalog";

export type SupplyChainSeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
export type SbomEcosystem = "npm" | "pypi" | "go";

export interface SbomComponent {
  name: string;
  version: string;
  purl: string;
  scope: "required" | "optional";
  license?: string;
  direct: boolean;
}

export interface SupplyChainVulnerability {
  id: string;
  cveId: string;
  packageName: string;
  installedVersion: string;
  fixedVersion: string;
  severity: SupplyChainSeverity;
  cvssScore: number;
  cweId: string;
  title: string;
  description: string;
  upgradeCommand: string;
  source: "OFFLINE_ADVISORY" | "OSV_LIVE";
  cisaKev?: boolean;
  kevDueDate?: string;
}

export interface CycloneDxSbom {
  bomFormat: "CycloneDX";
  specVersion: "1.5";
  serialNumber: string;
  version: number;
  metadata: {
    timestamp: string;
    tools: Array<{ vendor: string; name: string; version: string }>;
    component: {
      type: "application";
      name: string;
      version: string;
    };
  };
  components: Array<{
    type: "library";
    "bom-ref": string;
    name: string;
    version: string;
    purl: string;
    scope: "required" | "optional";
    licenses?: Array<{ license: { id: string } }>;
  }>;
  vulnerabilities: Array<{
    id: string;
    source: { name: string; url: string };
    ratings: Array<{ score: number; severity: string; method: "CVSSv31" }>;
    cwes: number[];
    description: string;
    recommendation: string;
    affects: Array<{ ref: string }>;
  }>;
}

export interface SupplyChainAuditResult {
  projectName: string;
  projectVersion: string;
  auditedAt: string;
  summary: {
    totalComponents: number;
    vulnerableComponents: number;
    totalVulnerabilities: number;
    criticalCount: number;
    highCount: number;
    mediumCount: number;
    lowCount: number;
    owaspA06Status: "PASS" | "WARN" | "FAIL";
    osvLiveQueried: boolean;
  };
  components: SbomComponent[];
  vulnerabilities: SupplyChainVulnerability[];
  cyclonedxSbom: CycloneDxSbom;
}

interface KnownAdvisory {
  packageName: string;
  cveId: string;
  fixedVersion: string;
  severity: SupplyChainSeverity;
  cvssScore: number;
  cweId: string;
  title: string;
  description: string;
  isAffected?: (installedVersion: string) => boolean;
}

const KNOWN_NPM_ADVISORIES: KnownAdvisory[] = [
  {
    packageName: "lodash",
    cveId: "CVE-2021-23337",
    fixedVersion: "4.17.21",
    severity: "HIGH",
    cvssScore: 7.2,
    cweId: "CWE-78",
    title: "Command Injection via template in lodash",
    description: "lodash versions prior to 4.17.21 are vulnerable to Command Injection via the template function.",
  },
  {
    packageName: "minimist",
    cveId: "CVE-2021-44906",
    fixedVersion: "1.2.6",
    severity: "CRITICAL",
    cvssScore: 9.8,
    cweId: "CWE-1321",
    title: "Prototype Pollution in minimist",
    description: "Minimist before 1.2.6 allows attackers to trick it into adding or modifying properties of Object.prototype.",
  },
  {
    packageName: "jsonwebtoken",
    cveId: "CVE-2022-23529",
    fixedVersion: "9.0.0",
    severity: "HIGH",
    cvssScore: 7.6,
    cweId: "CWE-20",
    title: "Insecure key retrieval / RCE in jsonwebtoken",
    description: "jsonwebtoken <= 8.5.1 allows arbitrary file write or signature bypass via crafted secretOrPublicKey.",
  },
  {
    packageName: "axios",
    cveId: "CVE-2023-45857",
    fixedVersion: "1.6.0",
    severity: "MEDIUM",
    cvssScore: 6.5,
    cweId: "CWE-352",
    title: "Cross-Site Request Forgery / XSRF-TOKEN leakage in axios",
    description: "Axios < 1.6.0 inadvertently reveals confidential XSRF-TOKEN cookies to third-party hosts.",
  },
  {
    packageName: "express",
    cveId: "CVE-2024-29041",
    fixedVersion: "4.19.2",
    severity: "MEDIUM",
    cvssScore: 6.1,
    cweId: "CWE-601",
    title: "Open Redirect in Express.js response.redirect()",
    description: "Express versions < 4.19.2 allow open redirects when untrusted user input is passed to res.location/redirect.",
  },
  {
    packageName: "semver",
    cveId: "CVE-2022-25883",
    fixedVersion: "7.5.2",
    severity: "HIGH",
    cvssScore: 7.5,
    cweId: "CWE-1333",
    title: "Regular Expression Denial of Service (ReDoS) in semver",
    description: "semver < 6.3.1 and 7.x < 7.5.2 are vulnerable to ReDoS via the new Range function on untrusted user input.",
    isAffected: (v: string) => {
      const tuple = parseSemverTuple(v);
      if (!tuple) return false;
      if (tuple[0] === 6) return compareSemver(v, "6.3.1") < 0;
      return compareSemver(v, "7.5.2") < 0;
    },
  },
  {
    packageName: "tar",
    cveId: "CVE-2021-37713",
    fixedVersion: "6.1.9",
    severity: "HIGH",
    cvssScore: 8.6,
    cweId: "CWE-22",
    title: "Arbitrary File Creation / Overwrite (Zip Slip) in tar",
    description: "node-tar < 6.1.9 fails to properly sanitize symlinks during archive extraction.",
  },
  {
    packageName: "follow-redirects",
    cveId: "CVE-2024-28849",
    fixedVersion: "1.15.6",
    severity: "MEDIUM",
    cvssScore: 6.5,
    cweId: "CWE-200",
    title: "Proxy-Authorization header leak in follow-redirects",
    description: "follow-redirects < 1.15.6 leaks Proxy-Authorization headers across cross-domain redirects.",
  },
  {
    packageName: "postcss",
    cveId: "CVE-2023-44270",
    fixedVersion: "8.4.31",
    severity: "MEDIUM",
    cvssScore: 5.3,
    cweId: "CWE-74",
    title: "Line return parsing error in PostCSS",
    description: "PostCSS < 8.4.31 mishandles external CSS line endings, enabling CSS injection in downstream tools.",
  },
  {
    packageName: "next",
    cveId: "CVE-2025-29927",
    fixedVersion: "15.2.3",
    severity: "CRITICAL",
    cvssScore: 9.1,
    cweId: "CWE-287",
    title: "Next.js Middleware Authorization Bypass",
    description: "Next.js < 15.2.3 allows attackers to bypass middleware checks using the x-middleware-subrequest header.",
  },
  {
    packageName: "ws",
    cveId: "CVE-2024-37890",
    fixedVersion: "8.17.1",
    severity: "HIGH",
    cvssScore: 7.5,
    cweId: "CWE-400",
    title: "Denial of Service via HTTP Upgrade headers in ws",
    description: "ws < 8.17.1 crashes when receiving a request with more headers than server.maxHeadersCount.",
  },
];

const KNOWN_PYPI_ADVISORIES: KnownAdvisory[] = [
  {
    packageName: "urllib3",
    cveId: "CVE-2023-45803",
    fixedVersion: "1.26.18",
    severity: "MEDIUM",
    cvssScore: 4.2,
    cweId: "CWE-200",
    title: "Request body leak on cross-origin redirect in urllib3",
    description: "urllib3 < 1.26.18 does not strip the HTTP request body on 301/302/303 redirects.",
  },
  {
    packageName: "cryptography",
    cveId: "CVE-2023-49083",
    fixedVersion: "41.0.6",
    severity: "HIGH",
    cvssScore: 7.5,
    cweId: "CWE-476",
    title: "NULL pointer dereference in cryptography PKCS12 parser",
    description: "Calling load_pkcs7_certificates with malformed input crashes Python processes.",
  },
  {
    packageName: "pyyaml",
    cveId: "CVE-2020-14343",
    fixedVersion: "5.4.0",
    severity: "CRITICAL",
    cvssScore: 9.8,
    cweId: "CWE-502",
    title: "Arbitrary Code Execution via yaml.load() in PyYAML",
    description: "PyYAML < 5.4 allows arbitrary Python code execution when parsing untrusted YAML.",
  },
  {
    packageName: "requests",
    cveId: "CVE-2023-32681",
    fixedVersion: "2.31.0",
    severity: "MEDIUM",
    cvssScore: 6.1,
    cweId: "CWE-200",
    title: "Proxy-Authorization header leak in Python requests",
    description: "requests < 2.31.0 leaks Proxy-Authorization headers to destination servers on redirect.",
  },
  {
    packageName: "django",
    cveId: "CVE-2023-46695",
    fixedVersion: "4.2.7",
    severity: "HIGH",
    cvssScore: 7.5,
    cweId: "CWE-400",
    title: "Denial of Service in Django UsernameField NFKC normalization",
    description: "Django < 4.2.7 is vulnerable to CPU exhaustion via crafted long username inputs.",
  },
];

const KNOWN_GO_ADVISORIES: KnownAdvisory[] = [
  {
    packageName: "golang.org/x/net",
    cveId: "CVE-2023-44487",
    fixedVersion: "0.17.0",
    severity: "HIGH",
    cvssScore: 7.5,
    cweId: "CWE-400",
    title: "HTTP/2 Rapid Reset Denial of Service in golang.org/x/net",
    description: "Malicious HTTP/2 clients can exhaust server resources via rapid RST_STREAM frames.",
  },
  {
    packageName: "golang.org/x/crypto",
    cveId: "CVE-2023-48795",
    fixedVersion: "0.17.0",
    severity: "MEDIUM",
    cvssScore: 5.9,
    cweId: "CWE-354",
    title: "Terrapin Prefix Truncation Attack in golang.org/x/crypto/ssh",
    description: "SSH transport before v0.17.0 allows extension negotiation downgrade via sequence manipulation.",
  },
  {
    packageName: "github.com/gin-gonic/gin",
    cveId: "CVE-2023-29401",
    fixedVersion: "1.9.1",
    severity: "HIGH",
    cvssScore: 7.5,
    cweId: "CWE-20",
    title: "Improper filename handling in Gin Context.FileAttachment",
    description: "Gin < v1.9.1 fails to sanitize Content-Disposition filenames properly.",
  },
];

const ADVISORIES_BY_ECOSYSTEM: Record<SbomEcosystem, KnownAdvisory[]> = {
  npm: KNOWN_NPM_ADVISORIES,
  pypi: KNOWN_PYPI_ADVISORIES,
  go: KNOWN_GO_ADVISORIES,
};

const OSV_ECOSYSTEM_NAME: Record<SbomEcosystem, string> = {
  npm: "npm",
  pypi: "PyPI",
  go: "Go",
};

/**
 * Normalizes a semver string (stripping ^, ~, >=, v) into [major, minor, patch].
 */
export function parseSemverTuple(rawVersion: string): [number, number, number] | null {
  const cleaned = rawVersion.trim().replace(/^[v^~>=<\s]+/, "").split("-")[0] || "";
  const parts = cleaned.split(".");
  if (parts.length < 1 || !/^\d+$/.test(parts[0] || "")) {
    return null;
  }
  const major = Number.parseInt(parts[0] || "0", 10);
  const minor = /^\d+$/.test(parts[1] || "") ? Number.parseInt(parts[1] || "0", 10) : 0;
  const patch = /^\d+$/.test(parts[2] || "") ? Number.parseInt(parts[2] || "0", 10) : 0;
  return [major, minor, patch];
}

export function compareSemver(a: string, b: string): number {
  const ta = parseSemverTuple(a);
  const tb = parseSemverTuple(b);
  if (!ta || !tb) return 0;
  for (let i = 0; i < 3; i++) {
    if (ta[i] > tb[i]) return 1;
    if (ta[i] < tb[i]) return -1;
  }
  return 0;
}

function buildPurl(name: string, version: string, ecosystem: SbomEcosystem = "npm"): string {
  if (ecosystem === "pypi") {
    return `pkg:pypi/${name.toLowerCase()}@${version}`;
  }
  if (ecosystem === "go") {
    return `pkg:golang/${name}@${version}`;
  }
  const encodedName = name.startsWith("@") ? `%40${name.slice(1)}` : name;
  return `pkg:npm/${encodedName}@${version}`;
}

/**
 * Extracts SBOM components from Python requirements.txt text.
 */
export function extractPypiComponents(requirementsTxt: string): SbomComponent[] {
  const components: SbomComponent[] = [];
  const seen = new Set<string>();

  for (const rawLine of requirementsTxt.split(/\r?\n/)) {
    const line = rawLine.split("#")[0]?.trim() || "";
    if (!line || line.startsWith("-")) continue;

    const match = /^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:==|>=|<=|~=|!=|>|<)?\s*([A-Za-z0-9.*+-]+)?/.exec(line);
    if (!match) continue;
    const name = match[1].toLowerCase();
    const version = (match[2] || "0.0.0").split(",")[0]?.trim() || "0.0.0";
    const key = `${name}@${version}`;
    if (seen.has(key)) continue;
    seen.add(key);

    components.push({
      name,
      version,
      purl: buildPurl(name, version, "pypi"),
      scope: "required",
      direct: true,
    });
  }

  return components.sort((a, b) => a.name.localeCompare(b.name));
}

function parseGoRequireLine(
  rawLine: string,
  inRequireBlock: boolean
): { inBlock: boolean; component?: SbomComponent } {
  const trimmed = rawLine.trim();
  if (!trimmed || trimmed.startsWith("//")) return { inBlock: inRequireBlock };
  if (trimmed.startsWith("require (")) return { inBlock: true };
  if (inRequireBlock && trimmed === ")") return { inBlock: false };
  if (!inRequireBlock && !trimmed.startsWith("require ")) return { inBlock: inRequireBlock };

  const body = trimmed.startsWith("require ") ? trimmed.slice("require ".length).trim() : trimmed;
  const match = /^([^\s]+)\s+v(\d+\.\d+\.\d+[^\s]*)/.exec(body);
  if (!match) return { inBlock: inRequireBlock };

  const isIndirect = /\/\/\s*indirect\b/i.test(body);

  return {
    inBlock: inRequireBlock,
    component: {
      name: match[1],
      version: match[2],
      purl: buildPurl(match[1], match[2], "go"),
      scope: "required",
      direct: !isIndirect,
    },
  };
}

/**
 * Extracts SBOM components from Go go.mod text.
 */
export function extractGoComponents(goModText: string): SbomComponent[] {
  const components: SbomComponent[] = [];
  const seen = new Set<string>();
  let inRequireBlock = false;

  for (const rawLine of goModText.split(/\r?\n/)) {
    const parsed = parseGoRequireLine(rawLine, inRequireBlock);
    inRequireBlock = parsed.inBlock;
    if (!parsed.component) continue;
    const key = `${parsed.component.name}@${parsed.component.version}`;
    if (seen.has(key)) continue;
    seen.add(key);
    components.push(parsed.component);
  }

  return components.sort((a, b) => a.name.localeCompare(b.name));
}

function addOrMergeComponent(
  map: Map<string, SbomComponent>,
  name: string,
  version: string,
  opts: { scope: "required" | "optional"; direct: boolean; license?: string }
) {
  if (!name || !version) return;
  const cleanVer = version.trim().replace(/^[v^~>=<\s]+/, "") || version.trim();
  const key = `${name}@${cleanVer}`;
  const existing = map.get(key);
  if (existing) {
    existing.direct = existing.direct || opts.direct;
    existing.license = existing.license || opts.license;
    return;
  }
  map.set(key, {
    name,
    version: cleanVer,
    purl: buildPurl(name, cleanVer),
    scope: opts.scope,
    license: opts.license,
    direct: opts.direct,
  });
}

function extractNameFromNodeModulesKey(pkgPath: string): string {
  const marker = "node_modules/";
  const idx = pkgPath.lastIndexOf(marker);
  if (idx === -1) return "";
  return pkgPath.slice(idx + marker.length);
}

function extractNpmLockPackages(
  packages: Record<string, Record<string, unknown>>,
  directSet: Set<string>,
  componentMap: Map<string, SbomComponent>
): void {
  for (const [pkgPath, meta] of Object.entries(packages)) {
    if (!pkgPath) continue;
    const name = extractNameFromNodeModulesKey(pkgPath);
    const version = typeof meta.version === "string" ? meta.version : "";
    if (!name || !version) continue;
    addOrMergeComponent(componentMap, name, version, {
      scope: meta.optional ? "optional" : "required",
      direct: directSet.has(name),
      license: typeof meta.license === "string" ? meta.license : undefined,
    });
  }
}

function extractNpmLegacyDeps(
  deps: Record<string, Record<string, unknown>>,
  directSet: Set<string>,
  componentMap: Map<string, SbomComponent>
): void {
  for (const [name, meta] of Object.entries(deps)) {
    const version = typeof meta.version === "string" ? meta.version : "";
    if (version) {
      addOrMergeComponent(componentMap, name, version, {
        scope: meta.optional ? "optional" : "required",
        direct: directSet.has(name),
      });
    }
    if (meta.dependencies && typeof meta.dependencies === "object") {
      extractNpmLegacyDeps(
        meta.dependencies as Record<string, Record<string, unknown>>,
        directSet,
        componentMap
      );
    }
  }
}

function addMissingManifestDeps(
  deps: Record<string, unknown>,
  scope: "required" | "optional",
  componentMap: Map<string, SbomComponent>
): void {
  const presentNames = new Set(Array.from(componentMap.values()).map((c) => c.name));
  for (const [name, rawVer] of Object.entries(deps)) {
    const ver = typeof rawVer === "string" ? rawVer : String(rawVer ?? "");
    if (!ver || presentNames.has(name)) continue;
    addOrMergeComponent(componentMap, name, ver, { scope, direct: true });
    presentNames.add(name);
  }
}

/**
 * Extracts SBOM components from package.json and optional package-lock.json.
 */
export function extractNpmComponents(
  manifestJson: Record<string, unknown>,
  lockfileJson?: Record<string, unknown> | null
): SbomComponent[] {
  const componentMap = new Map<string, SbomComponent>();

  const directDeps =
    manifestJson.dependencies && typeof manifestJson.dependencies === "object"
      ? (manifestJson.dependencies as Record<string, unknown>)
      : {};
  const devDeps =
    manifestJson.devDependencies && typeof manifestJson.devDependencies === "object"
      ? (manifestJson.devDependencies as Record<string, unknown>)
      : {};
  const directSet = new Set([...Object.keys(directDeps), ...Object.keys(devDeps)]);

  if (lockfileJson && typeof lockfileJson.packages === "object" && lockfileJson.packages !== null) {
    extractNpmLockPackages(lockfileJson.packages as Record<string, Record<string, unknown>>, directSet, componentMap);
  } else if (lockfileJson && typeof lockfileJson.dependencies === "object" && lockfileJson.dependencies !== null) {
    extractNpmLegacyDeps(lockfileJson.dependencies as Record<string, Record<string, unknown>>, directSet, componentMap);
  }

  addMissingManifestDeps(directDeps, "required", componentMap);
  addMissingManifestDeps(devDeps, "optional", componentMap);

  return Array.from(componentMap.values()).sort((a, b) => a.name.localeCompare(b.name));
}

async function queryOsvBatch(
  components: SbomComponent[],
  ecosystem: SbomEcosystem = "npm"
): Promise<{
  queried: boolean;
  findings: SupplyChainVulnerability[];
}> {
  if (components.length === 0) return { queried: false, findings: [] };
  const sample = components.slice(0, 80);
  const osvEcosystem = OSV_ECOSYSTEM_NAME[ecosystem];
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5000);
  try {
    const res = await fetch("https://api.osv.dev/v1/querybatch", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      signal: controller.signal,
      body: JSON.stringify({
        queries: sample.map((c) => ({
          package: { name: c.name, ecosystem: osvEcosystem },
          version: ecosystem === "go" ? `v${c.version}` : c.version,
        })),
      }),
    });
    if (!res.ok) return { queried: false, findings: [] };
    const data = (await res.json()) as {
      results?: Array<{ vulns?: Array<{ id: string; modified?: string }> }>;
    };
    const findings: SupplyChainVulnerability[] = [];
    const buildOsvUpgrade = (pkg: string) => {
      if (ecosystem === "pypi") return `pip install --upgrade ${pkg}`;
      if (ecosystem === "go") return `go get -u ${pkg}`;
      return `npm update ${pkg}`;
    };
    (data.results || []).forEach((entry, idx) => {
      const comp = sample[idx];
      if (!comp || !entry.vulns?.length) return;
      for (const v of entry.vulns.slice(0, 3)) {
        findings.push({
          id: `${comp.name}-${v.id}`,
          cveId: v.id,
          packageName: comp.name,
          installedVersion: comp.version,
          fixedVersion: "Check OSV Advisory",
          severity: "HIGH",
          cvssScore: 7.5,
          cweId: "CWE-1104",
          title: `${v.id} in ${comp.name}@${comp.version}`,
          description: `Live OSV.dev advisory ${v.id} affects ${comp.name} version ${comp.version}.`,
          upgradeCommand: buildOsvUpgrade(comp.name),
          source: "OSV_LIVE",
        });
      }
    });
    return { queried: true, findings };
  } catch {
    return { queried: false, findings: [] };
  } finally {
    clearTimeout(timer);
  }
}

function parseCweNumber(cweId: string): number {
  const digits = cweId.replaceAll(/\D/g, "");
  return digits ? Number.parseInt(digits, 10) : 1104;
}

function formatUpgradeCommand(ecosystem: SbomEcosystem, pkgName: string, fixedVersion: string): string {
  if (ecosystem === "pypi") return `pip install "${pkgName}>=${fixedVersion}"`;
  if (ecosystem === "go") return `go get ${pkgName}@v${fixedVersion}`;
  return `npm install ${pkgName}@^${fixedVersion}`;
}

function matchOfflineSupplyChainAdvisories(
  components: SbomComponent[],
  ecosystem: SbomEcosystem
): Map<string, SupplyChainVulnerability> {
  const vulnMap = new Map<string, SupplyChainVulnerability>();
  const advisories = ADVISORIES_BY_ECOSYSTEM[ecosystem];

  for (const comp of components) {
    if (comp.version === "0.0.0") continue;
    for (const adv of advisories) {
      if (comp.name !== adv.packageName) continue;
      const affected = adv.isAffected
        ? adv.isAffected(comp.version)
        : compareSemver(comp.version, adv.fixedVersion) < 0;
      if (!affected) continue;
      vulnMap.set(`${comp.name}:${adv.cveId}`, {
        id: `${comp.name}-${adv.cveId}`,
        cveId: adv.cveId,
        packageName: comp.name,
        installedVersion: comp.version,
        fixedVersion: adv.fixedVersion,
        severity: adv.severity,
        cvssScore: adv.cvssScore,
        cweId: adv.cweId,
        title: adv.title,
        description: adv.description,
        upgradeCommand: formatUpgradeCommand(ecosystem, comp.name, adv.fixedVersion),
        source: "OFFLINE_ADVISORY",
      });
    }
  }
  return vulnMap;
}

/**
 * Runs full SBOM extraction, OWASP A06 CVE auditing, and CycloneDX v1.5 generation.
 */
export async function auditSupplyChain(params: {
  ecosystem?: SbomEcosystem;
  manifestJson?: Record<string, unknown>;
  rawManifestText?: string;
  lockfileJson?: Record<string, unknown> | null;
  projectName?: string;
  liveOsvLookup?: boolean;
}): Promise<SupplyChainAuditResult> {
  const ecosystem: SbomEcosystem = params.ecosystem || "npm";
  const manifest = params.manifestJson || {};
  const projectName =
    params.projectName?.trim() ||
    (typeof manifest.name === "string" ? manifest.name : `veydris-${ecosystem}-target`);
  const projectVersion =
    typeof manifest.version === "string" ? manifest.version : "1.0.0";

  let components: SbomComponent[];
  if (ecosystem === "pypi") {
    components = extractPypiComponents(params.rawManifestText || "");
  } else if (ecosystem === "go") {
    components = extractGoComponents(params.rawManifestText || "");
  } else {
    components = extractNpmComponents(manifest, params.lockfileJson);
  }

  const vulnMap = matchOfflineSupplyChainAdvisories(components, ecosystem);

  // 2. Optional live OSV.dev enrichment
  let osvLiveQueried = false;
  if (params.liveOsvLookup) {
    const osv = await queryOsvBatch(components, ecosystem);
    osvLiveQueried = osv.queried;
    for (const f of osv.findings) {
      const key = `${f.packageName}:${f.cveId}`;
      if (!vulnMap.has(key)) {
        vulnMap.set(key, f);
      }
    }
  }

  const vulnerabilities = Array.from(vulnMap.values())
    .map((v) => {
      const kev = lookupCisaKevOffline(v.cveId);
      return kev ? { ...v, cisaKev: true, kevDueDate: kev.dueDate } : v;
    })
    .sort((a, b) => b.cvssScore - a.cvssScore);
  const criticalCount = vulnerabilities.filter((v) => v.severity === "CRITICAL").length;
  const highCount = vulnerabilities.filter((v) => v.severity === "HIGH").length;
  const mediumCount = vulnerabilities.filter((v) => v.severity === "MEDIUM").length;
  const lowCount = vulnerabilities.filter((v) => v.severity === "LOW").length;
  const vulnerableComponents = new Set(vulnerabilities.map((v) => v.packageName)).size;

  let owaspA06Status: "PASS" | "WARN" | "FAIL" = "PASS";
  if (criticalCount > 0 || highCount > 0) owaspA06Status = "FAIL";
  else if (vulnerabilities.length > 0) owaspA06Status = "WARN";

  const auditedAt = new Date().toISOString();
  const cyclonedxSbom: CycloneDxSbom = {
    bomFormat: "CycloneDX",
    specVersion: "1.5",
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: auditedAt,
      tools: [{ vendor: "Veydris", name: "veydris-supply-chain-scanner", version: "1.0.0" }],
      component: { type: "application", name: projectName, version: projectVersion },
    },
    components: components.map((c) => ({
      type: "library",
      "bom-ref": c.purl,
      name: c.name,
      version: c.version,
      purl: c.purl,
      scope: c.scope,
      ...(c.license ? { licenses: [{ license: { id: c.license } }] } : {}),
    })),
    vulnerabilities: vulnerabilities.map((v) => ({
      id: v.cveId,
      source: {
        name: v.source === "OSV_LIVE" ? "OSV.dev" : "Veydris Advisory Matrix",
        url: `https://osv.dev/vulnerability/${encodeURIComponent(v.cveId)}`,
      },
      ratings: [{ score: v.cvssScore, severity: v.severity.toLowerCase(), method: "CVSSv31" }],
      cwes: [parseCweNumber(v.cweId)],
      description: v.description,
      recommendation: `Upgrade ${v.packageName} to ${v.fixedVersion} (${v.upgradeCommand})`,
      affects: [{ ref: buildPurl(v.packageName, v.installedVersion, ecosystem) }],
    })),
  };

  return {
    projectName,
    projectVersion,
    auditedAt,
    summary: {
      totalComponents: components.length,
      vulnerableComponents,
      totalVulnerabilities: vulnerabilities.length,
      criticalCount,
      highCount,
      mediumCount,
      lowCount,
      owaspA06Status,
      osvLiveQueried,
    },
    components,
    vulnerabilities,
    cyclonedxSbom,
  };
}

/**
 * Reads package.json and package-lock.json from the workspace root and runs a full audit.
 */
export async function auditWorkspaceDependencies(
  rootDir = process.cwd(),
  liveOsvLookup = false
): Promise<SupplyChainAuditResult> {
  const pkgRaw = await fs.readFile(path.join(rootDir, "package.json"), "utf8");
  const manifestJson = JSON.parse(pkgRaw) as Record<string, unknown>;

  let lockfileJson: Record<string, unknown> | null = null;
  try {
    const lockRaw = await fs.readFile(path.join(rootDir, "package-lock.json"), "utf8");
    lockfileJson = JSON.parse(lockRaw) as Record<string, unknown>;
  } catch {
    lockfileJson = null;
  }

  return auditSupplyChain({ manifestJson, lockfileJson, liveOsvLookup });
}
