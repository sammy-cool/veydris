const MAX_TIMEOUT_MS = 60_000;
const MAX_RESPONSE_BYTES = 1_000_000;

/** A single request deadline; keep it active after fetch resolves with headers. */
export function scannerDeadline(timeoutMs: number, parent?: AbortSignal | null): AbortSignal {
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > MAX_TIMEOUT_MS) {
    throw new RangeError("Scanner timeout must be between 1 and 60000 milliseconds.");
  }
  const deadline = AbortSignal.timeout(timeoutMs);
  return parent ? AbortSignal.any([parent, deadline]) : deadline;
}

/** Stop waiting on cancellation, without leaving a listener on the signal. */
export async function waitForScannerOperation<T>(operation: () => Promise<T>, signal: AbortSignal): Promise<T> {
  signal.throwIfAborted();
  let onAbort: () => void = () => {};
  const aborted = new Promise<never>((_, reject) => {
    onAbort = () => reject(signal.reason);
    signal.addEventListener("abort", onAbort, { once: true });
  });
  try {
    return await Promise.race([aborted, operation()]);
  } finally {
    signal.removeEventListener("abort", onAbort);
  }
}

/** Read a bounded UTF-8 prefix. A timeout or stream failure is not an empty result. */
export async function readBoundedText(
  res: Response,
  maxBytes = MAX_RESPONSE_BYTES,
  timeoutMs = 5000,
): Promise<string> {
  return (await readBoundedTextWithCompletion(res, maxBytes, timeoutMs)).text;
}

/** A capped prefix can confirm presence, but cannot confirm absence. */
export async function readBoundedTextWithCompletion(
  res: Response,
  maxBytes: number,
  timeoutMs: number,
): Promise<{ text: string; complete: boolean }> {
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1 || maxBytes > MAX_RESPONSE_BYTES) {
    throw new RangeError("Scanner response limit must be between 1 and 1000000 bytes.");
  }
  const deadline = scannerDeadline(timeoutMs);
  if (!res.body) return { text: "", complete: true };

  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let output = "";
  let bytesRead = 0;
  let completed = false;

  try {
    while (bytesRead < maxBytes) {
      const { value, done } = await waitForScannerOperation(() => reader.read(), deadline);
      if (done) {
        completed = true;
        break;
      }
      const remaining = maxBytes - bytesRead;
      const slice = value.subarray(0, remaining);
      output += decoder.decode(slice, { stream: true });
      bytesRead += slice.byteLength;
    }
    return { text: output + decoder.decode(), complete: completed };
  } finally {
    // Cancellation may itself remain pending (e.g. a tee'd stream). Do not let
    // that delay the bounded read or mask its original failure.
    if (!completed) void reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}
