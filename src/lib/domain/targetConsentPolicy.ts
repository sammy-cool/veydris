/** Human-recorded consent references, never an execution credential. */
import type { ControlScope } from "./targetControlPolicy";

export const CONSENT_TTL_MS = 30 * 86_400_000;
export interface ConsentRecord extends ControlScope {
  version: string;
  ownerReference: string;
  approvalReference: string;
  submittedBy: string;
  submittedAt: Date;
  expiresAt: Date;
  reviewedBy: string | null;
  reviewedAt: Date | null;
  revokedAt: Date | null;
}
type ExpectedScope = { expectedUrl: string; expectedEnvironment: string };
export type ConsentInput = ExpectedScope & (
  | { action: "submit"; expectedVersion: string | null; ownerReference: string; approvalReference: string; expiresAt: Date }
  | { action: "review" | "revoke"; expectedVersion: string });

function ref(value: unknown): string {
  if (typeof value !== "string" || !/^[A-Za-z0-9][A-Za-z0-9 ._#-]{0,119}$/.test(value.trim())) throw new Error("Use non-secret reference identifiers of 1–120 characters.");
  return value.trim();
}
function version(value: unknown): value is string {
  return typeof value === "string" && /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(value);
}
function expiry(value: unknown, now: Date): Date {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value)) throw new Error("Choose a UTC expiry date.");
  const date = new Date(`${value}T00:00:00.000Z`);
  if (!Number.isFinite(+date) || date.toISOString().slice(0, 10) !== value || +date <= +now || +date - +now > CONSENT_TTL_MS) throw new Error("Expiry must be in the future and within 30 days.");
  return date;
}
function expectedScopeOf(input: Record<string, unknown>): ExpectedScope {
  if (typeof input.expectedUrl !== "string" || !input.expectedUrl || input.expectedUrl.length > 2048 || typeof input.expectedEnvironment !== "string" || !input.expectedEnvironment || input.expectedEnvironment.length > 80) throw new Error("Refresh the exact target scope first.");
  return { expectedUrl: input.expectedUrl, expectedEnvironment: input.expectedEnvironment };
}
export function parseConsentInput(value: unknown, now = new Date()): ConsentInput {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("A consent action object is required.");
  const input = value as Record<string, unknown>;
  const expectedScope = expectedScopeOf(input);
  if (input.action === "submit") {
    if (input.expectedVersion !== null && !version(input.expectedVersion)) throw new Error("Refresh the current record first.");
    if (input.confirmed !== true) throw new Error("Confirm that you reviewed the original consent reference and that this is not execution permission.");
    return { ...expectedScope, action: "submit", expectedVersion: input.expectedVersion, ownerReference: ref(input.ownerReference), approvalReference: ref(input.approvalReference), expiresAt: expiry(input.expiresOnUtc, now) };
  }
  if (input.action !== "review" && input.action !== "revoke") throw new Error("Unsupported consent action.");
  if (!version(input.expectedVersion)) throw new Error("Refresh the current record first.");
  if (input.action === "review" && input.confirmed !== true) throw new Error("Explicit independent review confirmation is required.");
  return { ...expectedScope, action: input.action, expectedVersion: input.expectedVersion };
}

export function consentState(record: ConsentRecord, scope: ControlScope, now = new Date()) {
  if (record.revokedAt) return "REVOKED";
  if (record.targetId !== scope.targetId || record.workspaceId !== scope.workspaceId || record.url !== scope.url || record.environment !== scope.environment) return "STALE_SCOPE";
  if (!(+record.submittedAt <= +now && +now < +record.expiresAt && +record.expiresAt - +record.submittedAt <= CONSENT_TTL_MS)) return "EXPIRED";
  if (record.reviewedAt === null && record.reviewedBy === null) return "PENDING_REVIEW";
  if (!record.reviewedBy || record.reviewedBy === record.submittedBy || !record.reviewedAt || !(+record.submittedAt <= +record.reviewedAt && +record.reviewedAt <= +now)) return "INVALID_REVIEW";
  return "REFERENCES_REVIEWED";
}

export function mayReviewConsent(record: ConsentRecord, scope: ControlScope, reviewerId: string, now = new Date()) {
  return Boolean(reviewerId && reviewerId !== record.submittedBy && consentState(record, scope, now) === "PENDING_REVIEW");
}

export function consentView(record: ConsentRecord | null, scope: ControlScope, reviewerId: string, now = new Date()) {
  const base = { currentScope: { url: scope.url, environment: scope.environment }, executionAuthorization: "NOT_GRANTED" as const, evidenceBasis: "ADMIN_RECORDED_REFERENCES" as const };
  if (!record) return { ...base, status: "NOT_RECORDED" as const, version: null, canReview: false };
  return { ...base, status: consentState(record, scope, now), version: record.version, canReview: mayReviewConsent(record, scope, reviewerId, now), recordedScope: { url: record.url, environment: record.environment }, ownerReference: record.ownerReference, approvalReference: record.approvalReference,
    submittedAt: record.submittedAt.toISOString(), expiresAt: record.expiresAt.toISOString(), reviewedAt: record.reviewedAt?.toISOString() ?? null, revokedAt: record.revokedAt?.toISOString() ?? null };
}
