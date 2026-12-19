/** A DNS observation is not legal ownership, application consent or an execution grant. */
export const CONTROL_TTL_MS = 24 * 60 * 60 * 1000;
export const CONTROL_PREFIX = "_veydris-control.";
const blockedSuffixes = ["localhost", "local", "internal", "lan", "home", "arpa", "test", "invalid", "example", "onion"];

export interface ControlScope {
  targetId: string;
  workspaceId: string;
  url: string;
  environment: string;
}
export interface ControlChallenge extends ControlScope {
  hostname: string;
  nonce: string;
  issuedAt: Date;
  expiresAt: Date;
  observedAt: Date | null;
  revokedAt: Date | null;
}

export function controlHostname(raw: string): string {
  if (!raw.startsWith("https://") || raw.length > 2048 || /[\s\\*?#]/.test(raw)) throw new Error("An exact HTTPS inventory URL is required.");
  const url = new URL(raw);
  const host = url.hostname;
  const labels = host.split(".");
  if (url.username || url.password || labels.length < 2 || host.length > 235 || !/^[a-z]/.test(labels.at(-1) ?? "")) throw new Error("A DNS hostname is required.");
  if (labels.some((label) => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) || blockedSuffixes.includes(labels.at(-1) ?? "")) throw new Error("A public-form DNS hostname is required.");
  return host;
}

/** Exact operator-controlled host allowlist. No wildcard or caller-supplied resolver. */
export function controlDnsAllowed(host: string, configured: string | undefined): boolean {
  return Boolean(configured?.split(",").map((entry) => entry.trim().toLowerCase()).includes(host));
}

export function controlState(challenge: ControlChallenge, scope: ControlScope, now = new Date()) {
  if (challenge.revokedAt) return "REVOKED";
  if (challenge.workspaceId !== scope.workspaceId || challenge.targetId !== scope.targetId || challenge.url !== scope.url || challenge.environment !== scope.environment) return "STALE_SCOPE";
  if (!(+challenge.issuedAt <= +now && +now < +challenge.expiresAt && +challenge.expiresAt - +challenge.issuedAt <= CONTROL_TTL_MS)) return "EXPIRED";
  if (challenge.observedAt && !(+challenge.issuedAt <= +challenge.observedAt && +challenge.observedAt <= +now)) return "INVALID_OBSERVATION";
  return challenge.observedAt ? "DNS_CONTROL_OBSERVED" : "PENDING";
}

export function controlTxtValue(nonce: string): string {
  return `veydris-control=${nonce}`;
}

export function matchesControlTxt(records: string[][], nonce: string): boolean {
  return records.some((chunks) => chunks.join("") === controlTxtValue(nonce));
}

export function controlView(challenge: ControlChallenge, scope: ControlScope, configured: string | undefined, now = new Date()) {
  return {
    status: controlState(challenge, scope, now),
    hostname: challenge.hostname,
    recordName: `${CONTROL_PREFIX}${challenge.hostname}.`,
    recordValue: controlTxtValue(challenge.nonce),
    issuedAt: challenge.issuedAt.toISOString(),
    expiresAt: challenge.expiresAt.toISOString(),
    observedAt: challenge.observedAt?.toISOString() ?? null,
    revokedAt: challenge.revokedAt?.toISOString() ?? null,
    verificationAvailable: controlDnsAllowed(challenge.hostname, configured),
    executionAuthorization: "NOT_GRANTED" as const,
  };
}
