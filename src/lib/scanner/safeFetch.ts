import { validateSsrfTarget } from "@/lib/security/ssrfValidator";
import { scannerDeadline, waitForScannerOperation } from "@/lib/scanner/responseLimits";

export { readBoundedText } from "@/lib/scanner/responseLimits";

/**
 * Shared HTTP wrapper with destination preflight, manual redirects and a deadline.
 * DNS preflight is not connection-bound validation or network-level isolation.
 */
export async function safeScannerFetch(
  url: string,
  init: RequestInit = {},
  timeoutMs = 5000
): Promise<Response> {
  const signal = scannerDeadline(timeoutMs, init.signal);
  const ssrfCheck = await waitForScannerOperation(() => validateSsrfTarget(url), signal);
  signal.throwIfAborted();
  if (!ssrfCheck.valid) {
    throw new Error(`SSRF Security Violation: ${ssrfCheck.error}`);
  }

  // Fetch resolves at headers; the signal must remain active for the body.
  return fetch(url, {
    ...init,
    redirect: "manual",
    signal,
  });
}
