import { isIP } from "node:net";
import { NextResponse } from "next/server";
import { z } from "zod";
import { apiError, parseJsonBody } from "@/lib/api/apiResponse";
import { enforceRbac } from "@/lib/auth/rbac";
import { getPageEvidence, savePageEvidence } from "@/lib/repositories/pageEvidenceRepository";
import { checkPersistentRateLimit } from "@/lib/security/rateLimiter";
import { validateTargetRegistration } from "@/lib/security/ssrfValidator";
import { pageEvidenceSchema } from "@/lib/website-check/pageEvidence";

const importRequest = z.strictObject({ url: z.string().max(2048), evidence: pageEvidenceSchema });
const privateResponse = { "Cache-Control": "private, no-store" };

function allowsPageImport(request: Request) {
  const site = request.headers.get("sec-fetch-site");
  if (request.signal.aborted || (site !== null && site !== "same-origin" && site !== "none")) return false;
  const origin = request.headers.get("origin");
  if (origin === null) return false;
  const parsed = URL.parse(origin);
  const received = new URL(request.url);
  const host = request.headers.get("host") ?? received.host;
  const httpsForwarded = parsed?.protocol === "https:" && request.headers.get("x-forwarded-proto") === "https";
  // The self-hosted Next server can synthesize an internal hostname in request.url.
  return Boolean(parsed && parsed.origin === origin && parsed.host === host
    && (parsed.protocol === received.protocol || httpsForwarded));
}

function importOrigin(value: string, path: string) {
  const registration = validateTargetRegistration(value);
  if (!registration.valid || !value.startsWith("https://")) return null;
  const url = new URL(registration.url);
  if (url.port || isIP(registration.hostname) || !registration.hostname.includes(".")) return null;
  const separator = value.indexOf("/", "https://".length);
  const submittedPath = separator === -1 ? "/" : value.slice(separator);
  return submittedPath === path && url.href === url.origin + path ? url.origin : null;
}

export async function GET(request: Request) {
  try {
    const rbac = await enforceRbac(request, ["ADMIN", "OPERATOR", "AUDITOR"]);
    if (!rbac.allowed) return rbac.errorResponse;
    const run = new URL(request.url).searchParams.get("run");
    if (run !== null && !/^[a-z0-9]{20,40}$/i.test(run)) return apiError("Invalid run identifier.", 400);
    const result = await getPageEvidence(rbac.auth.workspaceId, run);
    if (run && !result.selected) return apiError("Page check not found.", 404);
    return NextResponse.json(result, { headers: privateResponse });
  } catch {
    return apiError("Page checks could not be loaded.", 500);
  }
}

export async function POST(request: Request) {
  try {
    const rbac = await enforceRbac(request, ["ADMIN", "OPERATOR"]);
    if (!rbac.allowed) return rbac.errorResponse;
    const { userId, workspaceId, source } = rbac.auth;
    if (!userId || source !== "internal_session" || !allowsPageImport(request)) return apiError("A same-origin workspace session is required.", 403);
    const key = z.uuid().safeParse(request.headers.get("idempotency-key"));
    if (!key.success) return apiError("A valid Idempotency-Key header is required.", 400);
    const body = await parseJsonBody(request, undefined, 16_384);
    if (!body.ok) return body.response;
    const input = importRequest.safeParse(body.data);
    if (!input.success) return apiError("Choose an unchanged Veydris page evidence file.", 400);
    const { url, evidence } = input.data;
    const origin = importOrigin(url, evidence.path);
    if (!origin) return apiError("Use a public HTTPS URL with the exact measured path and no credentials, query, or fragment.", 400);
    const limit = await checkPersistentRateLimit(`page-evidence:${workspaceId}`, 30, 60_000, { failClosed: true });
    if (!limit.allowed) return NextResponse.json({ error: "Evidence import is temporarily limited. Try again shortly." },
      { status: 429, headers: { ...privateResponse, "Retry-After": String(limit.resetSeconds) } });
    const result = await savePageEvidence({ actorId: userId, workspaceId, requestKey: key.data, origin, evidence });
    if (!result) return apiError("This import key already belongs to different evidence.", 409);
    return NextResponse.json({ id: result.id }, { status: result.created ? 201 : 200, headers: privateResponse });
  } catch {
    return apiError("Page evidence could not be saved. Retry the same import.", 500);
  }
}
