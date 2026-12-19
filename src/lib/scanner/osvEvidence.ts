/** OSV querybatch returns identifiers, not severity or remediation evidence. */
export interface OsvComponent { name: string; version: string; versionUnresolved?: boolean }
export interface OsvReference { packageName: string; version: string; advisoryId: string }
export interface OsvEvidence {
  status: "NOT_REQUESTED" | "NO_COMPONENTS" | "UNAVAILABLE" | "PARTIAL" | "RETURNED";
  totalComponents: number;
  queriedComponents: number;
  references: OsvReference[];
}
const MAX_COMPONENTS = 80;
const MAX_REFERENCES = 1000;
const MAX_BYTES = 1024 * 1024;
let active = 0;

export function emptyOsvEvidence(totalComponents: number, status: OsvEvidence["status"] = "NOT_REQUESTED"): OsvEvidence {
  return { status, totalComponents, queriedComponents: 0, references: [] };
}
function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("Invalid OSV object");
  return value as Record<string, unknown>;
}
function parseReferences(entry: Record<string, unknown>, component: OsvComponent): OsvReference[] {
  if (entry.vulns === undefined) return [];
  if (!Array.isArray(entry.vulns) || entry.vulns.length > MAX_REFERENCES) throw new Error("Invalid OSV references");
  const ids = new Set<string>();
  for (const item of entry.vulns) {
    const id = object(item).id;
    if (typeof id !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(id)) throw new Error("Invalid OSV identifier");
    ids.add(id);
  }
  return Array.from(ids, advisoryId => ({ packageName: component.name, version: component.version, advisoryId }));
}
export function parseOsvBatch(data: unknown, sample: readonly OsvComponent[], totalComponents: number): OsvEvidence {
  const results = object(data).results;
  if (!Array.isArray(results) || results.length !== sample.length) throw new Error("OSV result count mismatch");
  let partial = sample.length < totalComponents;
  const references: OsvReference[] = [];
  for (const [index, value] of results.entries()) {
    const entry = object(value);
    if (entry.next_page_token !== undefined) {
      if (typeof entry.next_page_token !== "string") throw new Error("Invalid OSV pagination token");
      partial ||= Boolean(entry.next_page_token);
    }
    references.push(...parseReferences(entry, sample[index]));
    if (references.length > MAX_REFERENCES) throw new Error("OSV reference budget exceeded");
  }
  return { status: partial ? "PARTIAL" : "RETURNED", totalComponents, queriedComponents: sample.length, references };
}
async function readResponse(response: Response, signal: AbortSignal, deadline: number): Promise<unknown> {
  if (!response.ok || !response.body || Number(response.headers.get("content-length")) > MAX_BYTES) {
    void response.body?.cancel().catch(() => {});
    throw new Error("OSV response unavailable or oversized");
  }
  const reader = response.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let bytes = 0;
  let text = "";
  let complete = false;
  const cancel = () => { void reader.cancel().catch(() => {}); };
  signal.addEventListener("abort", cancel, { once: true });
  try {
    while (true) {
      if (performance.now() >= deadline) throw new Error("OSV deadline exceeded");
      signal.throwIfAborted();
      const { done, value } = await reader.read();
      signal.throwIfAborted();
      if (done) { complete = true; return JSON.parse(text + decoder.decode()); }
      bytes += value.byteLength;
      if (bytes > MAX_BYTES) throw new Error("OSV response exceeds byte budget");
      text += decoder.decode(value, { stream: true });
    }
  } finally {
    signal.removeEventListener("abort", cancel);
    if (!complete) cancel();
    reader.releaseLock();
  }
}
function eligibleComponent(component: OsvComponent): boolean {
  return !component.versionUnresolved && component.name.length <= 214 && /^[A-Za-z0-9@][A-Za-z0-9@/._-]*$/.test(component.name)
    && component.version.length <= 128 && /^\d[0-9A-Za-z.+_-]*$/.test(component.version)
    && component.version !== "0.0.0";
}
export async function queryOsvEvidence(components: readonly OsvComponent[], ecosystem: "npm" | "pypi" | "go"): Promise<OsvEvidence> {
  if (!components.length) return emptyOsvEvidence(0, "NO_COMPONENTS");
  const sample = components.filter(eligibleComponent).slice(0, MAX_COMPONENTS);
  if (!sample.length || active >= 2) return emptyOsvEvidence(components.length, "UNAVAILABLE");
  const names = { npm: "npm", pypi: "PyPI", go: "Go" };
  const controller = new AbortController();
  const deadline = performance.now() + 5000;
  const timer = setTimeout(() => controller.abort(), 5000);
  active++;
  try {
    const response = await fetch("https://api.osv.dev/v1/querybatch", {
      method: "POST", redirect: "error", credentials: "omit", cache: "no-store",
      headers: { "Content-Type": "application/json" }, signal: controller.signal,
      body: JSON.stringify({ queries: sample.map(c => ({ package: { name: c.name, ecosystem: names[ecosystem] }, version: ecosystem === "go" ? `v${c.version}` : c.version })) }),
    });
    return parseOsvBatch(await readResponse(response, controller.signal, deadline), sample, components.length);
  } catch {
    return emptyOsvEvidence(components.length, "UNAVAILABLE");
  } finally {
    clearTimeout(timer);
    active--;
  }
}
