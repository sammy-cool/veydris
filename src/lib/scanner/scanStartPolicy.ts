/** Request principal and immutable job scope used at the worker boundary. */
export type ScanPrincipal = {
  authenticated: boolean;
  workspaceId: string;
  source: string;
  userRole?: string;
  userId?: string;
  userEmail?: string;
  keyId?: string;
};

export type ScanStartScope = {
  scanJobId: string;
  targetId: string;
  targetUrl: string;
  workspaceId: string;
  profile: string;
};

export function canStartScan(initial: ScanPrincipal, current: ScanPrincipal): boolean {
  if (!initial.authenticated || !current.authenticated || !initial.workspaceId.trim()) return false;
  if (initial.userRole !== "ADMIN" && initial.userRole !== "OPERATOR") return false;
  if (initial.source !== "api_key" && initial.source !== "internal_session") return false;
  if (initial.source === "api_key" && !initial.keyId) return false;
  if (initial.source === "internal_session" && !initial.userEmail) return false;
  return initial.workspaceId === current.workspaceId && initial.source === current.source &&
    initial.userRole === current.userRole && initial.userId === current.userId &&
    initial.userEmail === current.userEmail && initial.keyId === current.keyId;
}

/** Match the original target and profile, not just a job ID. */
export function queuedScanClaimWhere(scope: ScanStartScope) {
  return {
    id: scope.scanJobId,
    targetId: scope.targetId,
    profile: scope.profile,
    status: "QUEUED",
    target: { workspaceId: scope.workspaceId, url: scope.targetUrl },
  };
}

/** Active work and completion must still belong to the original target. */
export function runningScanScopeWhere(scope: ScanStartScope) {
  return { ...queuedScanClaimWhere(scope), status: "RUNNING" };
}

/** A rejected claim may fail only a still-queued job in its original workspace. */
export function scanFailureWhere(scope: ScanStartScope, claimed: boolean) {
  return {
    id: scope.scanJobId,
    targetId: scope.targetId,
    profile: scope.profile,
    status: claimed ? "RUNNING" : "QUEUED",
    target: { workspaceId: scope.workspaceId },
  };
}

export async function authorizeScanStart(options: {
  initial: ScanPrincipal;
  revalidate: () => Promise<ScanPrincipal>;
  claim: () => Promise<boolean>;
  signal?: AbortSignal;
}): Promise<boolean> {
  options.signal?.throwIfAborted();
  const current = await options.revalidate();
  options.signal?.throwIfAborted();
  if (!canStartScan(options.initial, current)) return false;
  // The caller records a successful claim before checking cancellation again.
  return options.claim();
}
