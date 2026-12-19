import type { VulnerabilityDto } from "../../types";

export const FINDING_PAGE_SIZE = 50;
export const MAX_FINDING_PAGE = 1000;
const severities = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
const statuses = ["OPEN", "IN_REVIEW", "RESOLVED", "FALSE_POSITIVE"];

export interface FindingFilters {
  severity: string;
  status: string;
  targetId: string;
  q: string;
  page: number;
}

export interface FindingPage {
  items: VulnerabilityDto[];
  total: number;
  page: number;
  limit: number;
  totalPages: number;
}

export function readFindingFilters(params: URLSearchParams): FindingFilters {
  const rawPage = params.get("page") || "1";
  const page = /^\d{1,7}$/.test(rawPage) ? Number(rawPage) : 1;
  return {
    severity: params.get("severity") || "ALL",
    status: params.get("status") || "ALL",
    targetId: params.get("targetId") || "ALL",
    q: (params.get("q") || "").trim(),
    page: Math.min(MAX_FINDING_PAGE, Math.max(1, page)),
  };
}

export function findingQuery(filters: FindingFilters, format?: "paginated" | "csv"): URLSearchParams {
  const params = new URLSearchParams();
  for (const key of ["severity", "status", "targetId", "q"] as const) {
    if (filters[key] && (key === "q" || filters[key] !== "ALL")) params.set(key, filters[key]);
  }
  if (filters.page !== 1 || format) params.set("page", String(filters.page));
  if (format) {
    params.set("limit", String(FINDING_PAGE_SIZE));
    params.set("format", format);
  }
  return params;
}

export function nextFindingFilters(current: FindingFilters, changes: Partial<FindingFilters>): FindingFilters {
  return { ...current, page: 1, ...changes };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

function hasRequiredFields(value: Record<string, unknown>): boolean {
  return ["id", "targetId", "title", "affectedUrl", "httpMethod", "description", "detectedAt"]
    .every(key => typeof value[key] === "string") &&
    typeof value.cvssScore === "number" && Number.isFinite(value.cvssScore) &&
    value.cvssScore >= 0 && value.cvssScore <= 10 &&
    typeof value.severity === "string" && severities.includes(value.severity) &&
    typeof value.status === "string" && statuses.includes(value.status);
}

function hasOptionalFields(value: Record<string, unknown>): boolean {
  return ["targetName", "targetUrl", "scanJobId", "cveId", "cweId", "parameter", "proofOfConcept", "remediation", "kevDueDate", "resolvedAt"]
    .every(key => value[key] == null || typeof value[key] === "string") &&
    (value.cisaKev === undefined || typeof value.cisaKev === "boolean");
}

function matchesFilters(value: Record<string, unknown>, filters: FindingFilters): boolean {
  return (filters.targetId === "ALL" || value.targetId === filters.targetId) &&
    (filters.severity === "ALL" || value.severity === filters.severity) &&
    (filters.status === "ALL" || value.status === filters.status);
}

export function parseFindingPage(value: unknown, filters: FindingFilters): FindingPage {
  if (!isRecord(value) || !Array.isArray(value.items) || value.items.length > FINDING_PAGE_SIZE ||
      value.page !== filters.page || value.limit !== FINDING_PAGE_SIZE ||
      typeof value.total !== "number" || !Number.isSafeInteger(value.total) || value.total < 0 ||
      value.totalPages !== Math.ceil(value.total / FINDING_PAGE_SIZE)) {
    throw new Error("Invalid finding page response");
  }
  if (!value.items.every(item => isRecord(item) && hasRequiredFields(item) && hasOptionalFields(item) && matchesFilters(item, filters))) {
    throw new Error("Invalid or mismatched finding record");
  }
  return { items: value.items as VulnerabilityDto[], total: value.total, page: filters.page,
    limit: FINDING_PAGE_SIZE, totalPages: Math.ceil(value.total / FINDING_PAGE_SIZE) };
}
