/** Local planning evidence only. Never consume this object as an execution grant. */
export const AUTHORIZATION_DOSSIER_SCHEMA = "veydris.target-authorization-draft.v1";
const DAY_MS = 86_400_000;
const MAX_REVIEW_DAYS = 30;

export interface DossierScope {
  workspaceId: string;
  targetId: string;
  url: string;
  environment: string;
}

export interface DossierInput {
  scope: DossierScope;
  approvalReference: string;
  ownerReference: string;
  expiresOnUtc: string;
  confirmed: boolean;
}

function reference(value: string, label: string): string {
  const trimmed = value.trim();
  if (!/^[A-Za-z0-9][A-Za-z0-9 ._#-]{0,119}$/.test(trimmed)) {
    throw new Error(`${label} must be a non-secret identifier of 1–120 characters (letters, digits, spaces, . _ # -).`);
  }
  return trimmed;
}

function exactUrl(raw: string): string {
  if (!raw.startsWith("https://") || raw.length > 2048 || /[\s\\*?#]/.test(raw)) throw new Error("Use an exact registered URL without wildcards, query strings or fragments.");
  const url = new URL(raw);
  if (url.protocol !== "https:" || url.username || url.password) {
    throw new Error("The draft requires a registered HTTPS URL without embedded credentials.");
  }
  return url.href;
}

function expiry(value: string, nowMs: number): string {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) throw new Error("Select a UTC expiry date.");
  const end = new Date(`${value}T00:00:00.000Z`);
  if (!Number.isFinite(end.getTime()) || end.toISOString().slice(0, 10) !== value) throw new Error("Invalid UTC expiry date.");
  const remaining = end.getTime() - nowMs;
  if (remaining <= 0 || remaining > MAX_REVIEW_DAYS * DAY_MS) throw new Error("Expiry must be in the future and no more than 30 days from preparation.");
  return end.toISOString();
}

export function buildTargetAuthorizationDossier(input: DossierInput, now = new Date()) {
  const { scope } = input;
  if (!input.confirmed) throw new Error("Confirm that this is a planning record, not authorization to execute.");
  if (!scope.workspaceId.trim() || !scope.targetId.trim() || !["production", "staging", "development"].includes(scope.environment)) {
    throw new Error("Choose a registered target in a known workspace and environment.");
  }
  const targetUrl = exactUrl(scope.url);
  return {
    schema: AUTHORIZATION_DOSSIER_SCHEMA,
    provenance: "LOCAL_USER_SUPPLIED_DRAFT" as const,
    ownershipStatus: "NOT_VERIFIED" as const,
    executionAuthorization: "NOT_GRANTED" as const,
    preparedAt: now.toISOString(),
    expiresAt: expiry(input.expiresOnUtc, now.getTime()),
    scope: { workspaceId: scope.workspaceId, targetId: scope.targetId, url: scope.url, environment: scope.environment, targetUrl, boundary: "EXACT_REGISTERED_URL_ONLY" as const },
    references: {
      approval: reference(input.approvalReference, "Approval reference"),
      owner: reference(input.ownerReference, "Asset owner reference"),
    },
    restrictions: { subdomainsIncluded: false, redirectsIncluded: false, networkExecutionAllowed: false },
    limitation: "Planning evidence only. Not an ownership proof, signed approval, execution grant or verified permission. Validate original consent and current scope independently.",
  };
}

export type TargetAuthorizationDossier = ReturnType<typeof buildTargetAuthorizationDossier>;

/** Detect stale local drafts. A matching result never establishes authorization. */
export function matchesCurrentDossierScope(draft: TargetAuthorizationDossier, scope: DossierScope, now = new Date()): boolean {
  return draft.scope.workspaceId === scope.workspaceId && draft.scope.targetId === scope.targetId &&
    draft.scope.url === scope.url && draft.scope.environment === scope.environment &&
    Date.parse(draft.preparedAt) <= now.getTime() && now.getTime() < Date.parse(draft.expiresAt);
}
