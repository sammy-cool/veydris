/** Dashboard scope helpers: client routing, not server authorization. */
export function scopedDashboardPath(path: string, targetId: string): string {
  if (targetId === "ALL") return path;
  return `${path}${path.includes("?") ? "&" : "?"}targetId=${encodeURIComponent(targetId)}`;
}

export function matchesDashboardScope(data: unknown, targetId: string): boolean {
  if (!data || typeof data !== "object" || !("scopedTarget" in data)) return false;
  const scope = data.scopedTarget;
  if (targetId === "ALL") return scope === null;
  return Boolean(scope && typeof scope === "object" && "id" in scope && scope.id === targetId);
}

export function isCurrentDashboardRequest(signal: AbortSignal, requested: string, current: string): boolean {
  return !signal.aborted && requested === current;
}

export function summarizeRecordedGates(total: number, passed: number, failed: number) {
  const complete = total > 0 && passed + failed === total;
  let status: "PASSED" | "FAILED" | "NOT_CONFIGURED" = "NOT_CONFIGURED";
  if (failed > 0) status = "FAILED";
  else if (complete) status = "PASSED";
  return { status, passRate: complete ? Math.round(passed / total * 100) : null };
}
