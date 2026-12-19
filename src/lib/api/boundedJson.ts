/** Bounded JSON intake. Route schemas still own semantic validation. */
export const DEFAULT_JSON_BYTES = 1024 * 1024;
export const SOURCE_JSON_BYTES = 4 * 1024 * 1024;
export const MANIFEST_JSON_BYTES = 5 * 1024 * 1024;
export const JSON_READ_TIMEOUT_MS = 10_000;

export class JsonBodyError extends Error {
  readonly status: number;
  constructor(message: string, status: number) { super(message); this.status = status; }
}

async function readChunk(reader: ReadableStreamDefaultReader<Uint8Array>, signal: AbortSignal) {
  const failure = new JsonBodyError("JSON request timed out or was cancelled", 408);
  if (signal.aborted) throw failure;
  let abort = () => {};
  const stopped = new Promise<never>((_, reject) => {
    abort = () => reject(failure);
    signal.addEventListener("abort", abort, { once: true });
  });
  try { return await Promise.race([reader.read(), stopped]); }
  finally { signal.removeEventListener("abort", abort); }
}

function parseObject(text: string): Record<string, unknown> {
  const value: unknown = JSON.parse(text);
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new JsonBodyError("Request body must be a JSON object", 400);
  }
  return value as Record<string, unknown>;
}

function validateLimits(maxBytes: number, timeoutMs: number) {
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1 || maxBytes > MANIFEST_JSON_BYTES ||
      !Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > JSON_READ_TIMEOUT_MS) {
    throw new RangeError("Invalid JSON intake limits");
  }
}

export async function readBoundedJsonObject(
  req: Pick<Request, "headers" | "body" | "bodyUsed" | "signal">, maxBytes = DEFAULT_JSON_BYTES, timeoutMs = JSON_READ_TIMEOUT_MS
): Promise<Record<string, unknown>> {
  validateLimits(maxBytes, timeoutMs);
  if (Number(req.headers.get("content-length")) > maxBytes) {
    void req.body?.cancel().catch(() => {});
    throw new JsonBodyError("JSON request exceeds byte limit", 413);
  }
  if (!req.body || req.bodyUsed || req.body.locked) throw new JsonBodyError("Invalid JSON request body", 400);
  const reader = req.body.getReader();
  const deadline = performance.now() + timeoutMs;
  const signal = AbortSignal.any([req.signal, AbortSignal.timeout(timeoutMs)]);
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let bytes = 0;
  let text = "";
  let complete = false;
  try {
    while (true) {
      const { done, value } = await readChunk(reader, signal);
      if (signal.aborted || performance.now() >= deadline) throw new JsonBodyError("JSON request timed out or was cancelled", 408);
      if (done) { complete = true; return parseObject(text + decoder.decode()); }
      bytes += value.byteLength;
      if (bytes > maxBytes) throw new JsonBodyError("JSON request exceeds byte limit", 413);
      text += decoder.decode(value, { stream: true });
    }
  } catch (error) {
    if (error instanceof JsonBodyError) throw error;
    throw new JsonBodyError("Invalid JSON request body", 400);
  } finally {
    if (!complete) void reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}
