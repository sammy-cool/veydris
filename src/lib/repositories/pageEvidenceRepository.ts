import { createHash } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import { prisma } from "@/lib/db/prisma";
import { isPrismaUniqueConstraintError } from "@/lib/api/apiResponse";
import { UNASSESSED_TARGET } from "@/lib/domain/targetAssessment";
import { pageEvidenceImportSchema, pageEvidenceSchema, type PageEvidence } from "@/lib/website-check/pageEvidence";

const details = {
  id: true, targetId: true, origin: true, path: true, environment: true, createdAt: true, evidence: true,
} as const;

function retryableWriteFailure(error: unknown, unique: boolean) {
  if (unique) return true;
  if (!error || typeof error !== "object" || !("code" in error)) return false;
  return error.code === "P1008" || error.code === "P2034";
}

export async function savePageEvidence(input: {
  workspaceId: string; actorId: string; requestKey: string; origin: string; evidence: PageEvidence;
}) {
  const { workspaceId, actorId, requestKey, origin, evidence } = input;
  const key = { workspaceId, actorId, requestKey };
  const where = { workspaceId_actorId_requestKey: key, target: { workspaceId } };
  const json = JSON.stringify(evidence);
  const fingerprint = createHash("sha256").update(JSON.stringify([origin, json])).digest("hex");
  const validForNewRun = pageEvidenceImportSchema.safeParse(evidence).success;
  const replay = (found: { id: string; fingerprint: string }) =>
    found.fingerprint === fingerprint ? { id: found.id, created: false } : null;

  const write = () => prisma.$transaction(async tx => {
    const existing = await tx.pageEvidenceRun.findUnique({ where, select: { id: true, fingerprint: true } });
    if (existing) {
      return replay(existing);
    }
    if (!validForNewRun) {
      return undefined;
    }
    const rootTarget = await tx.target.findFirst({
      where: { workspaceId, url: { in: [origin, origin + "/"] } },
      orderBy: { url: "asc" },
      select: { id: true, environment: true },
    });
    const target = rootTarget ?? await tx.target.upsert({
      where: { workspaceId_url: { workspaceId, url: origin } },
      create: { workspaceId, url: origin, name: new URL(origin).hostname, ...UNASSESSED_TARGET },
      update: {},
      select: { id: true, environment: true },
    });
    const run = await tx.pageEvidenceRun.create({
      data: { ...key, origin, targetId: target.id, environment: target.environment,
        path: evidence.path, fingerprint, evidence: json },
      select: { id: true },
    });
    return { id: run.id, created: true };
  });

  // SQLite/libSQL can reject a deferred transaction when it upgrades from a
  // reader to a writer. Retry the whole transaction with a fresh snapshot.
  for (let attempt = 0; ; attempt++) {
    try {
      return await write();
    } catch (error) {
      const unique = isPrismaUniqueConstraintError(error);
      if (unique) {
        const existing = await prisma.pageEvidenceRun.findUnique({ where, select: { id: true, fingerprint: true } });
        if (existing) return replay(existing);
      }
      if (attempt >= 2 || !retryableWriteFailure(error, unique)) throw error;
      await delay(15 * (attempt + 1));
    }
  }
}

export async function getPageEvidence(workspaceId: string, run: string | null) {
  const recent = await prisma.pageEvidenceRun.findMany({
    where: { workspaceId, target: { workspaceId } },
    orderBy: [{ createdAt: "desc" }, { id: "desc" }],
    take: 25,
    select: { id: true, origin: true, path: true, createdAt: true, environment: true },
  });
  if (!run) return { recent, selected: null, earlier: null };
  const selected = await prisma.pageEvidenceRun.findFirst({
    where: { id: run, workspaceId, target: { workspaceId } }, select: details,
  });
  if (!selected) return { recent, selected: null, earlier: null };
  const earlier = await prisma.pageEvidenceRun.findFirst({
    where: {
      workspaceId, target: { workspaceId }, targetId: selected.targetId, path: selected.path,
      origin: selected.origin, environment: selected.environment,
      OR: [{ createdAt: { lt: selected.createdAt } }, { createdAt: selected.createdAt, id: { lt: selected.id } }],
    },
    orderBy: [{ createdAt: "desc" }, { id: "desc" }],
    select: details,
  });
  const decode = (row: typeof selected) => {
    const parsed = pageEvidenceSchema.parse(JSON.parse(row.evidence));
    return { ...row, evidence: parsed };
  };
  return { recent, selected: decode(selected), earlier: earlier ? decode(earlier) : null };
}
