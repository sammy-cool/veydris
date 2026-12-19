/** Recent workspace records, not a delivery receipt or an unread-notification count. */
export interface NotificationFinding {
  id: string;
  severity: string;
  title: string;
  targetName?: string;
  affectedUrl?: string;
}

export interface NotificationScan {
  id: string;
  status: string;
  targetName?: string;
  targetUrl?: string;
  findingsCount: number;
}

export interface NotificationSnapshot {
  findings: NotificationFinding[];
  scans: NotificationScan[];
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function optionalString(value: unknown): string | undefined {
  return typeof value === "string" ? value : undefined;
}

function parseFinding(value: unknown): NotificationFinding {
  if (!isRecord(value) || typeof value.id !== "string" || typeof value.title !== "string" ||
      typeof value.severity !== "string" || value.status !== "OPEN") {
    throw new Error("Invalid finding record");
  }
  return { id: value.id, title: value.title, severity: value.severity,
    targetName: optionalString(value.targetName), affectedUrl: optionalString(value.affectedUrl) };
}

function parseScan(value: unknown): NotificationScan {
  if (!isRecord(value) || typeof value.id !== "string" || typeof value.status !== "string" ||
      typeof value.findingsCount !== "number" || !Number.isSafeInteger(value.findingsCount) || value.findingsCount < 0) {
    throw new Error("Invalid scan record");
  }
  return { id: value.id, status: value.status, findingsCount: value.findingsCount,
    targetName: optionalString(value.targetName), targetUrl: optionalString(value.targetUrl) };
}

export async function loadNotificationSnapshot(signal: AbortSignal, request = fetch): Promise<NotificationSnapshot> {
  const options: RequestInit = { signal, cache: "no-store" };
  const [findingsResponse, scansResponse] = await Promise.all([
    request("/api/vulnerabilities?status=OPEN&limit=4", options),
    request("/api/scans?limit=3", options),
  ]);
  if (!findingsResponse.ok || !scansResponse.ok) throw new Error("Workspace records unavailable");
  const [findings, scans]: unknown[] = await Promise.all([findingsResponse.json(), scansResponse.json()]);
  signal.throwIfAborted();
  if (!Array.isArray(findings) || findings.length > 4 || !Array.isArray(scans) || scans.length > 3) {
    throw new Error("Invalid workspace record response");
  }
  return { findings: findings.map(parseFinding), scans: scans.map(parseScan) };
}

export type NotificationState =
  | { status: "loading" }
  | { status: "ready"; snapshot: NotificationSnapshot }
  | { status: "unavailable" };

/** One request pair in flight, one trailing refresh, no work after closing the panel. */
export function createNotificationRefresh(
  publish: (state: NotificationState) => void,
  load = loadNotificationSnapshot,
  intervalMs = 500,
  timeoutMs = 10_000,
) {
  let stopped = false;
  let pending = false;
  let active: AbortController | null = null;
  let timer: ReturnType<typeof setTimeout> | undefined;

  function schedule() {
    if (stopped || active || timer !== undefined || !pending) return;
    timer = setTimeout(() => {
      timer = undefined;
      void run();
    }, intervalMs);
  }

  async function run() {
    if (stopped || active) return;
    pending = false;
    const controller = new AbortController();
    active = controller;
    const deadline = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const snapshot = await load(controller.signal);
      if (!stopped) publish(controller.signal.aborted ? { status: "unavailable" } : { status: "ready", snapshot });
    } catch {
      if (!stopped) publish({ status: "unavailable" });
    } finally {
      clearTimeout(deadline);
      controller.abort(); // Also cancels the sibling request if one fails.
      active = null;
      schedule();
    }
  }

  publish({ status: "loading" });
  void run();
  return {
    refresh() {
      pending = true;
      schedule();
    },
    stop() {
      stopped = true;
      clearTimeout(timer);
      active?.abort();
    },
  };
}
