import { NextResponse } from "next/server";
import { enforceRbac, Role } from "@/lib/auth/rbac";
import type { AuthValidationResult } from "@/lib/auth/apiKeyValidator";
import { logger } from "@/lib/logger";

export interface ApiHandlerContext {
  auth?: AuthValidationResult;
  requestId: string;
}

export interface ApiHandlerOptions {
  allowedRoles?: Role[];
  errorMessage?: string;
}

export function getRequestId(req: Request): string {
  return req.headers.get("x-request-id") || crypto.randomUUID();
}

export function apiSuccess<T>(data: T, status = 200, requestId?: string): NextResponse {
  const res = NextResponse.json(data, { status });
  if (requestId) {
    res.headers.set("X-Request-Id", requestId);
  }
  return res;
}

export function apiError(
  error: string,
  status = 500,
  details?: string,
  requestId?: string
): NextResponse {
  const payload: Record<string, unknown> = { error };
  if (details && process.env.NODE_ENV !== "production") {
    payload.details = details;
  }
  if (requestId) {
    payload.requestId = requestId;
  }

  const res = NextResponse.json(payload, { status });
  if (requestId) {
    res.headers.set("X-Request-Id", requestId);
  }
  return res;
}

export function isPrismaNotFoundError(err: unknown): boolean {
  if (!err || typeof err !== "object") return false;
  if ("code" in err && (err as { code?: unknown }).code === "P2025") return true;
  if (err instanceof Error && err.message.toLowerCase().includes("not found in")) {
    return true;
  }
  return false;
}

/** Checks whether a caught error represents a Prisma P2002 unique constraint collision. */
export function isPrismaUniqueConstraintError(err: unknown): boolean {
  if (!err || typeof err !== "object") return false;
  if ("code" in err && (err as { code?: unknown }).code === "P2002") return true;
  return err instanceof Error && err.message.includes("UNIQUE constraint failed");
}

/** Escapes CSV values safely with OWASP formula-injection mitigation. */
export function escapeCsvCell(value: unknown): string {
  const str = value === null || value === undefined ? "" : String(value);
  const safeStr = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
  return `"${safeStr.replaceAll('"', '""')}"`;
}

export function clampPaginationLimit(
  raw: string | number | null | undefined,
  defaultLimit = 50,
  maxLimit = 200
): number {
  const parsed = typeof raw === "number" ? raw : Number.parseInt(String(raw ?? ""), 10);
  if (!Number.isFinite(parsed) || parsed <= 0) {
    return defaultLimit;
  }
  return Math.min(parsed, maxLimit);
}

export async function parseJsonBody<T extends Record<string, unknown> = Record<string, unknown>>(
  req: Request,
  requestId?: string
): Promise<{ ok: true; data: T } | { ok: false; response: NextResponse }> {
  try {
    const body = await req.json();
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return {
        ok: false,
        response: apiError("Request body must be a JSON object", 400, undefined, requestId),
      };
    }
    return { ok: true, data: body as T };
  } catch {
    return {
      ok: false,
      response: apiError("Invalid JSON request body", 400, undefined, requestId),
    };
  }
}

/**
 * Centralized API route wrapper providing:
 * - Request ID correlation (X-Request-Id)
 * - Optional RBAC enforcement
 * - Uniform structured error logging & safe JSON error responses
 */
export function withApiHandler(
  handler: (req: Request, ctx: ApiHandlerContext) => Promise<NextResponse | Response>,
  options: ApiHandlerOptions = {}
) {
  return async (req: Request): Promise<NextResponse | Response> => {
    const requestId = getRequestId(req);

    try {
      let auth: AuthValidationResult | undefined;
      if (options.allowedRoles && options.allowedRoles.length > 0) {
        const rbac = await enforceRbac(req, options.allowedRoles);
        if (!rbac.allowed) {
          const errRes =
            rbac.errorResponse ?? apiError("Forbidden", 403, undefined, requestId);
          errRes.headers.set("X-Request-Id", requestId);
          return errRes;
        }
        auth = rbac.auth;
      }

      const response = await handler(req, { auth, requestId });
      response.headers.set("X-Request-Id", requestId);
      return response;
    } catch (error: unknown) {
      const err = error instanceof Error ? error : new Error(String(error));
      let safePath = req.url;
      try {
        safePath = new URL(req.url).pathname;
      } catch {
        // Fallback to raw URL string when req.url is relative
      }
      logger.error(options.errorMessage || "Unhandled API route error", {
        requestId,
        path: safePath,
        method: req.method,
        error: err,
      });

      return apiError(
        options.errorMessage || "Internal server error",
        500,
        err.message,
        requestId
      );
    }
  };
}
