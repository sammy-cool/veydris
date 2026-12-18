import { validateRequestAuth, type AuthValidationResult } from "@/lib/auth/apiKeyValidator";
import { claimQueuedScan, failActiveScan } from "@/lib/repositories/scanRepository";
import { authorizeScanStart, type ScanStartScope } from "./scanStartPolicy";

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
  return {
    async start(signal?: AbortSignal): Promise<void> {
      claimed = await authorizeScanStart({
        initial,
        revalidate: () => validateRequestAuth(credentials, { recordUsage: false }),
        claim: () => claimQueuedScan(scope),
        signal,
      });
      if (!claimed) throw new Error("Scan start rejected: authorization or queued target state changed.");
      signal?.throwIfAborted();
    },
    fail(logs: string[]): Promise<boolean> {
      return failActiveScan(scope, claimed, logs);
    },
  };
}

export type ScanExecutionBoundary = ReturnType<typeof createScanExecutionBoundary>;
