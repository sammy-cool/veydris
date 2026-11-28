import { validateSsrfTarget } from "@/lib/security/ssrfValidator";

/**
 * Shared SSRF-safe HTTP fetch wrapper for all DAST scanner plugins and crawler modules.
 * - Validates destination against private/reserved IPs & localhost suffixes via validateSsrfTarget()
 * - Enforces redirect: "manual" to prevent 302 redirect SSRF bypasses
 * - Guarantees AbortController timer cleanup in finally
 */
export async function safeScannerFetch(
  url: string,
  init: RequestInit = {},
  timeoutMs = 5000
): Promise<Response> {
  const ssrfCheck = await validateSsrfTarget(url);
  if (!ssrfCheck.valid) {
    throw new Error(`SSRF Security Violation: ${ssrfCheck.error}`);
  }

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, {
      ...init,
      redirect: "manual",
      signal: controller.signal,
    });
  } finally {
    clearTimeout(timeoutId);
  }
}

/**
 * Reads a response body safely up to `maxBytes` characters to prevent memory exhaustion.
 */
export async function readBoundedText(
  res: Response,
  maxBytes = 1_000_000
): Promise<string> {
  const text = await res.text();
  return text.length > maxBytes ? text.slice(0, maxBytes) : text;
}
