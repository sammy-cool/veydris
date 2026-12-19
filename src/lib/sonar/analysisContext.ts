/** A result is usable only for the same submitted inputs and asset scope. */
export function matchesAnalysisContext<T>(submitted: readonly T[], current: readonly T[]): boolean {
  return submitted.length === current.length && submitted.every((value, index) => Object.is(value, current[index]));
}

export function validAnalysisScope(value: unknown, workspaceId: string | undefined, targetId: string | null): boolean {
  if (!value || typeof value !== "object" || !workspaceId) return false;
  const scope = value as Record<string, unknown>;
  return scope.workspaceId === workspaceId && scope.targetId === targetId;
}

export function validHistoryEnvelope(value: unknown, workspaceId: string | undefined, targetId: string | null): boolean {
  if (!validAnalysisScope(value, workspaceId, targetId)) return false;
  const envelope = value as Record<string, unknown>;
  if (typeof envelope.truncated !== "boolean" || !Array.isArray(envelope.analyses) || envelope.analyses.length > 20) return false;
  return envelope.analyses.every(record => validHistoryRecord(record, workspaceId, targetId));
}

function validHistoryRecord(value: unknown, workspaceId: string | undefined, targetId: string | null): boolean {
  if (!value || typeof value !== "object") return false;
  const record = value as Record<string, unknown>;
  return record.workspaceId === workspaceId && typeof record.id === "string" && typeof record.fileName === "string" &&
    typeof record.analyzedAt === "string" && (targetId === null || record.targetId === targetId) &&
    (record.issuesJson === null || typeof record.issuesJson === "string") && typeof record.detailsAvailable === "boolean";
}
