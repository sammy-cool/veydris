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
  init.signal?.throwIfAborted();
  const ssrfCheck = await validateSsrfTarget(url);
  init.signal?.throwIfAborted();
  if (!ssrfCheck.valid) {
    throw new Error(`SSRF Security Violation: ${ssrfCheck.error}`);
  }

  const controller = new AbortController();
  const signal = init.signal
    ? AbortSignal.any([init.signal, controller.signal])
    : controller.signal;
  const timeoutId = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, {
      ...init,
      redirect: "manual",
      signal,
    });
  } finally {
    clearTimeout(timeoutId);
  }
}

/**
 * Streams a response body safely up to `maxBytes` bytes and cancels any remaining stream to prevent memory exhaustion.
 */
export async function readBoundedText(
  res: Response,
  maxBytes = 1_000_000
): Promise<string> {
  if (!res.body) {
    const fallback = await res.text().catch(() => "");
    return fallback.length > maxBytes ? fallback.slice(0, maxBytes) : fallback;
  }

  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let output = "";
  let bytesRead = 0;

  try {
    while (bytesRead < maxBytes) {
      const { value, done } = await reader.read();
      if (done || !value) break;
      const remaining = maxBytes - bytesRead;
      const slice = value.byteLength > remaining ? value.subarray(0, remaining) : value;
      output += decoder.decode(slice, { stream: true });
      bytesRead += slice.byteLength;
      if (value.byteLength >= remaining) {
        break;
      }
    }
    output += decoder.decode();
    return output;
  } finally {
    await reader.cancel().catch(() => {});
  }
}
