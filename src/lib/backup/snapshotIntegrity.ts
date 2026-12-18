/** Bounded, read-only snapshot inspection. A checksum is not a signature. */
export const MAX_BACKUP_BYTES = 5 * 1024 * 1024;
export const BACKUP_SECTIONS = ["targets", "vulnerabilities", "scanJobs", "customRules", "complianceAudits", "auditLogs"] as const;

export class BackupInputError extends Error {
  readonly status: number;
  constructor(message: string, status = 400) {
    super(message);
    this.status = status;
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export async function backupChecksum(payload: Record<string, unknown>): Promise<string> {
  const content = Object.fromEntries(Object.entries(payload).filter(([key]) => key !== "checksum" && key !== "action"));
  const bytes = new TextEncoder().encode(JSON.stringify(content));
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function inspectSections(data: Record<string, unknown>, counts: Record<string, unknown>) {
  const inspected: Record<string, number> = {};
  for (const section of BACKUP_SECTIONS) {
    if (!Object.hasOwn(data, section)) {
      if (Object.hasOwn(counts, section)) throw new BackupInputError(`Snapshot count has no section: ${section}.`);
      continue;
    }
    const records = data[section];
    if (!Array.isArray(records) || !records.every(isRecord)) {
      throw new BackupInputError(`Invalid snapshot section: ${section}.`);
    }
    if (Object.hasOwn(counts, section) && counts[section] !== records.length) {
      throw new BackupInputError(`Snapshot count mismatch: ${section}.`);
    }
    inspected[section] = records.length;
  }
  if (Object.keys(inspected).length === 0) throw new BackupInputError("Snapshot has no recognized record sections.");
  return inspected;
}

export async function inspectBackupSnapshot(value: unknown) {
  if (!isRecord(value) || value.schemaVersion !== 2 || !isRecord(value.data)) {
    throw new BackupInputError("Unsupported snapshot envelope. Expected schemaVersion 2 and a data object.");
  }
  if (value.action !== undefined && value.action !== "validate" && value.action !== "restore") {
    throw new BackupInputError("Unsupported snapshot action.");
  }
  if (typeof value.checksum !== "string" || !/^[a-f0-9]{64}$/.test(value.checksum) || value.checksum !== await backupChecksum(value)) {
    throw new BackupInputError("Backup checksum mismatch or missing SHA-256 checksum.");
  }
  if (value.counts !== undefined && !isRecord(value.counts)) throw new BackupInputError("Invalid snapshot counts.");
  const counts = inspectSections(value.data, value.counts ?? {});
  return { restoreRequested: value.action === "restore", counts };
}

async function readChunk(reader: ReadableStreamDefaultReader<Uint8Array>, deadline: AbortSignal) {
  const failure = new BackupInputError("Snapshot read deadline exceeded or request cancelled.", 408);
  if (deadline.aborted) throw failure;
  let abort: () => void = () => {};
  const expired = new Promise<never>((_, reject) => {
    abort = () => reject(failure);
    deadline.addEventListener("abort", abort, { once: true });
  });
  try {
    return await Promise.race([reader.read(), expired]);
  } finally {
    deadline.removeEventListener("abort", abort);
  }
}

async function readSnapshotText(req: Request, deadline: AbortSignal): Promise<string> {
  if (!req.body) throw new BackupInputError("Missing snapshot body.");
  const reader = req.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let size = 0;
  let text = "";
  let completed = false;
  try {
    while (true) {
      const { done, value } = await readChunk(reader, deadline);
      if (done) { completed = true; return text + decoder.decode(); }
      size += value.byteLength;
      if (size > MAX_BACKUP_BYTES) throw new BackupInputError("Snapshot exceeds 5 MiB.", 413);
      text += decoder.decode(value, { stream: true });
    }
  } finally {
    if (!completed) void reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

export async function readBackupSnapshot(req: Request, timeoutMs = 10_000): Promise<unknown> {
  if (Number(req.headers.get("content-length")) > MAX_BACKUP_BYTES) {
    throw new BackupInputError("Snapshot exceeds 5 MiB.", 413);
  }
  try {
    return JSON.parse(await readSnapshotText(req, AbortSignal.any([req.signal, AbortSignal.timeout(timeoutMs)])));
  } catch (error) {
    if (error instanceof BackupInputError) throw error;
    throw new BackupInputError("Invalid or interrupted JSON snapshot.");
  }
}
