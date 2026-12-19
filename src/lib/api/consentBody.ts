export class ConsentBodyError extends Error {
  readonly status: number;
  constructor(message: string, status: number) { super(message); this.status = status; }
}

async function nextChunk(reader: ReadableStreamDefaultReader<Uint8Array>, signal: AbortSignal) {
  const failure = new ConsentBodyError("Consent request timed out or was cancelled.", 408);
  if (signal.aborted) throw failure;
  let abort = () => {};
  const stopped = new Promise<never>((_, reject) => {
    abort = () => reject(failure);
    signal.addEventListener("abort", abort, { once: true });
  });
  try { return await Promise.race([reader.read(), stopped]); }
  finally { signal.removeEventListener("abort", abort); }
}

export async function readConsentBody(req: Request, maxBytes = 4096, timeoutMs = 5000): Promise<unknown> {
  if (req.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase() !== "application/json") throw new ConsentBodyError("Expected application/json.", 415);
  if (Number(req.headers.get("content-length")) > maxBytes) throw new ConsentBodyError("Consent request too large.", 413);
  if (!req.body) throw new ConsentBodyError("Missing consent body.", 400);
  const reader = req.body.getReader();
  const signal = AbortSignal.any([req.signal, AbortSignal.timeout(timeoutMs)]);
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let text = "";
  let bytes = 0;
  let complete = false;
  try {
    while (true) {
      const { done, value } = await nextChunk(reader, signal);
      if (done) { complete = true; return JSON.parse(text + decoder.decode()); }
      bytes += value.byteLength;
      if (bytes > maxBytes) throw new ConsentBodyError("Consent request too large.", 413);
      text += decoder.decode(value, { stream: true });
    }
  } catch (error) {
    if (error instanceof ConsentBodyError) throw error;
    throw new ConsentBodyError("Invalid JSON consent request.", 400);
  } finally {
    if (!complete) void reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}
