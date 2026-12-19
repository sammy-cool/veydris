import { randomUUID } from "node:crypto";
import type { Prisma } from "@prisma/client";
import { prisma } from "@/lib/db/prisma";
import type { ControlScope } from "@/lib/domain/targetControlPolicy";
import { CONSENT_TTL_MS, mayReviewConsent, type ConsentInput, type ConsentRecord } from "@/lib/domain/targetConsentPolicy";

type Actor = { id: string; email: string };
const scopedTarget = (scope: ControlScope) => ({ id: scope.targetId, workspaceId: scope.workspaceId, url: scope.url, environment: scope.environment });
const recordScope = (scope: ControlScope) => ({ targetId: scope.targetId, workspaceId: scope.workspaceId });
const versionWhere = (scope: ControlScope, version: string) => ({ ...recordScope(scope), version, target: { is: scopedTarget(scope) } });

export async function readConsent(scope: ControlScope) {
  return prisma.targetConsentRecord.findFirst({ where: recordScope(scope) });
}

async function submitRecord(tx: Prisma.TransactionClient, scope: ControlScope, input: Extract<ConsentInput, { action: "submit" }>, actor: Actor, existing: ConsentRecord | null, nextVersion: string, now: Date) {
  if (!(+now < +input.expiresAt && +input.expiresAt - +now <= CONSENT_TTL_MS)) return false;
  const data = { ...scope, version: nextVersion, ownerReference: input.ownerReference, approvalReference: input.approvalReference, submittedBy: actor.id, submittedAt: now, expiresAt: input.expiresAt, reviewedBy: null, reviewedAt: null, revokedAt: null };
  if (!existing) {
    await tx.targetConsentRecord.create({ data });
    return true;
  }
  return (await tx.targetConsentRecord.updateMany({ where: versionWhere(scope, existing.version), data })).count === 1;
}

async function changeRecord(tx: Prisma.TransactionClient, scope: ControlScope, input: Exclude<ConsentInput, { action: "submit" }>, actor: Actor, existing: ConsentRecord | null, nextVersion: string, now: Date) {
  if (!existing || existing.revokedAt) return false;
  if (input.action === "review" && !mayReviewConsent(existing, scope, actor.id, now)) return false;
  const data = input.action === "review" ? { reviewedBy: actor.id, reviewedAt: now, version: nextVersion } : { revokedAt: now, version: nextVersion };
  return (await tx.targetConsentRecord.updateMany({ where: { ...versionWhere(scope, existing.version), revokedAt: null }, data })).count === 1;
}

export async function mutateConsent(scope: ControlScope, input: ConsentInput, actor: Actor) {
  if (input.expectedUrl !== scope.url || input.expectedEnvironment !== scope.environment) return false;
  return prisma.$transaction(async (tx) => {
    const target = await tx.target.findFirst({ where: scopedTarget(scope), select: { id: true } });
    const user = await tx.user.findFirst({ where: { id: actor.id, workspaceId: scope.workspaceId, disabled: false, role: "ADMIN" }, select: { id: true } });
    if (!target || !user) return false;
    const existing = await tx.targetConsentRecord.findFirst({ where: recordScope(scope) });
    if ((existing?.version ?? null) !== input.expectedVersion) return false;
    const now = new Date();
    const nextVersion = randomUUID();
    const changed = input.action === "submit"
      ? await submitRecord(tx, scope, input, actor, existing, nextVersion, now)
      : await changeRecord(tx, scope, input, actor, existing, nextVersion, now);
    if (!changed) return false;
    // Record the version and actor, but never consent documents, tokens or target URL paths.
    await tx.auditLog.create({ data: { workspaceId: scope.workspaceId, targetId: scope.targetId, actor: actor.email, action: `TARGET_CONSENT_${input.action.toUpperCase()}`, details: JSON.stringify({ actorId: actor.id, version: nextVersion, previousVersion: input.expectedVersion, executionAuthorization: "NOT_GRANTED" }) } });
    return true;
  });
}
