import type { TargetDto } from "../../types";

export const TARGET_PAGE_SIZE = 50;
export const MAX_TARGET_PAGE = 1000;

export interface TargetPage {
  items: TargetDto[];
  total: number;
  page: number;
  limit: number;
  totalPages: number;
}

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function count(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function validDate(value: unknown): boolean {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

function validTarget(value: unknown, workspaceId: string): boolean {
  if (!record(value) || value.workspaceId !== workspaceId) return false;
  return ["id", "name", "url"].every(key => typeof value[key] === "string" && Boolean(value[key])) &&
    typeof value.environment === "string" && typeof value.sslStatus === "string" &&
    count(value.securityScore) && value.securityScore <= 100 && validDate(value.createdAt) &&
    (value.lastScannedAt === null || validDate(value.lastScannedAt)) && validCounts(value._count);
}

function validCounts(value: unknown): boolean {
  return record(value) && count(value.vulnerabilities) && count(value.scanJobs) && count(value.codeAnalyses);
}

export function targetPageQuery(page: number): string {
  if (!Number.isSafeInteger(page) || page < 1 || page > MAX_TARGET_PAGE) throw new Error("Invalid inventory page");
  return `/api/targets?format=paginated&limit=${TARGET_PAGE_SIZE}&page=${page}`;
}

export function parseTargetPage(value: unknown, page: number, workspaceId: string): TargetPage {
  targetPageQuery(page);
  if (!workspaceId || !record(value) || !Array.isArray(value.items) || value.items.length > TARGET_PAGE_SIZE ||
      value.page !== page || value.limit !== TARGET_PAGE_SIZE || !count(value.total) ||
      value.totalPages !== Math.ceil(value.total / TARGET_PAGE_SIZE)) throw new Error("Invalid inventory response");
  const ids = new Set<string>();
  for (const item of value.items) {
    if (!validTarget(item, workspaceId) || ids.has(item.id)) throw new Error("Invalid or mismatched inventory record");
    ids.add(item.id);
  }
  return { items: value.items as TargetDto[], total: value.total, page, limit: TARGET_PAGE_SIZE, totalPages: Math.ceil(value.total / TARGET_PAGE_SIZE) };
}

export async function loadTargetPage(page: number, workspaceId: string, signal: AbortSignal, request = fetch): Promise<TargetPage> {
  const response = await request(targetPageQuery(page), { signal, cache: "no-store" });
  if (!response.ok) throw new Error(`Inventory unavailable (HTTP ${response.status}).`);
  const result = parseTargetPage(await response.json(), page, workspaceId);
  signal.throwIfAborted();
  return result;
}

/** Client-side exclusion only. Authorization and target scope are still enforced by the API. */
export function createTargetActionLock() {
  let active = false;
  return {
    acquire() {
      if (active) return false;
      active = true;
      return true;
    },
    release() { active = false; },
  };
}
