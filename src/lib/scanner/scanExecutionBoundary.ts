import { validateRequestAuth, type AuthValidationResult } from "@/lib/auth/apiKeyValidator";
import { claimQueuedScan, failActiveScan, isRunningScanInScope } from "@/lib/repositories/scanRepository";
import { createActiveScanGuard, scanAuthorizationDecision } from "./activeScanGuard";
import { authorizeScanStart, canStartScan, type ScanStartScope } from "./scanStartPolicy";

/** Keep only credential headers, not the original request body or disconnect signal. */
export function captureScanCredentials(req: Request): Request {
  const headers = new Headers();
  for (const name of ["authorization", "cookie"]) {
    const value = req.headers.get(name);
    if (value !== null) headers.set(name, value);
  }
  return new Request(req.url, { headers });
}

export function createScanExecutionBoundary(
  credentials: Request,
  initial: AuthValidationResult,
  scope: ScanStartScope
) {
  let claimed = false;
  let completing = false;
  const revalidate = () => validateRequestAuth(credentials, { recordUsage: false });
  const principalValid = async () => canStartScan(initial, await revalidate());
  return {
    async start(signal?: AbortSignal): Promise<void> {
      claimed = await authorizeScanStart({
        initial,
        revalidate: async () => {
          const allowed = await scanAuthorizationDecision(principalValid, signal ?? new AbortController().signal);
          return allowed ? initial : { ...initial, authenticated: false };
        },
        claim: () => claimQueuedScan(scope),
        signal,
      });
      if (!claimed) throw new Error("Scan start rejected: authorization or queued target state changed.");
      signal?.throwIfAborted();
    },
    active(parent?: AbortSignal) {
      return createActiveScanGuard({ parent, authorize: async () => {
        if (!claimed || !await principalValid()) return false;
        return completing || isRunningScanInScope(scope);
      } });
    },
    beginCompletion() { completing = true; },
    scope,
    fail(logs: string[]): Promise<boolean> {
      return failActiveScan(scope, claimed, logs);
    },
  };
}

export type ScanExecutionBoundary = ReturnType<typeof createScanExecutionBoundary>;
