import { randomBytes } from "node:crypto";
import { prisma } from "@/lib/db/prisma";
import { CONTROL_TTL_MS, controlHostname, controlState, type ControlChallenge, type ControlScope } from "@/lib/domain/targetControlPolicy";

export async function readControlScope(targetId: string, workspaceId: string) {
  const target = await prisma.target.findFirst({ where: { id: targetId, workspaceId }, select: { id: true, workspaceId: true, url: true, environment: true } });
  if (!target) return null;
  return { targetId: target.id, workspaceId: target.workspaceId, url: target.url, environment: target.environment };
}

export async function readControlChallenge(scope: ControlScope) {
  return prisma.targetControlChallenge.findFirst({ where: { targetId: scope.targetId, workspaceId: scope.workspaceId } });
}

function scopeWhere(scope: ControlScope) {
  return { targetId: scope.targetId, workspaceId: scope.workspaceId, url: scope.url, environment: scope.environment,
    target: { is: { id: scope.targetId, workspaceId: scope.workspaceId, url: scope.url, environment: scope.environment } } };
}

export async function issueControlChallenge(scope: ControlScope, actor: string) {
  const hostname = controlHostname(scope.url);
  const now = new Date();
  const data = { ...scope, hostname, nonce: randomBytes(32).toString("hex"), issuedAt: now, expiresAt: new Date(now.getTime() + CONTROL_TTL_MS), observedAt: null, revokedAt: null };
  return prisma.$transaction(async (tx) => {
    const target = await tx.target.findFirst({ where: { id: scope.targetId, workspaceId: scope.workspaceId, url: scope.url, environment: scope.environment }, select: { id: true } });
    if (!target) throw new Error("Target scope changed.");
    const record = await tx.targetControlChallenge.upsert({ where: { targetId: scope.targetId }, create: data, update: data });
    await tx.auditLog.create({ data: { workspaceId: scope.workspaceId, actor, targetId: scope.targetId, action: "TARGET_CONTROL_CHALLENGE_ISSUED", details: JSON.stringify({ hostname, expiresAt: data.expiresAt.toISOString(), executionAuthorization: "NOT_GRANTED" }) } });
    return record;
  });
}

export async function recordControlObservation(scope: ControlScope, challenge: ControlChallenge, actor: string) {
  const now = new Date();
  if (controlState(challenge, scope, now) !== "PENDING") return false;
  return prisma.$transaction(async (tx) => {
    const updated = await tx.targetControlChallenge.updateMany({ where: { ...scopeWhere(scope), nonce: challenge.nonce, revokedAt: null, observedAt: null, expiresAt: { gt: now }, issuedAt: { lte: now } }, data: { observedAt: now } });
    if (updated.count !== 1) return false;
    await tx.auditLog.create({ data: { workspaceId: scope.workspaceId, actor, targetId: scope.targetId, action: "TARGET_DNS_CONTROL_OBSERVED", details: JSON.stringify({ hostname: challenge.hostname, observedAt: now.toISOString(), executionAuthorization: "NOT_GRANTED" }) } });
    return true;
  });
}

export async function revokeControlChallenge(scope: ControlScope, challenge: ControlChallenge, actor: string) {
  const now = new Date();
  return prisma.$transaction(async (tx) => {
    const updated = await tx.targetControlChallenge.updateMany({ where: { targetId: scope.targetId, workspaceId: scope.workspaceId, nonce: challenge.nonce, revokedAt: null, target: { is: { id: scope.targetId, workspaceId: scope.workspaceId } } }, data: { revokedAt: now } });
    if (updated.count !== 1) return false;
    await tx.auditLog.create({ data: { workspaceId: scope.workspaceId, actor, targetId: scope.targetId, action: "TARGET_CONTROL_CHALLENGE_REVOKED", details: JSON.stringify({ revokedAt: now.toISOString(), executionAuthorization: "NOT_GRANTED" }) } });
    return true;
  });
}
