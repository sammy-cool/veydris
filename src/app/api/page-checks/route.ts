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

function noStore(response: Response) {
  response.headers.set("Cache-Control", "private, no-store");
  return response;
}

function allowsPageImport(request: Request) {
  const site = request.headers.get("sec-fetch-site");
  if (request.signal.aborted || (site !== null && site !== "same-origin" && site !== "none")) return false;
  const origin = request.headers.get("origin");
  if (origin === null) return false;
  const parsed = URL.parse(origin);
  const received = new URL(request.url);
  const host = request.headers.get("host") ?? received.host;
  const protocol = received.protocol === "https:" || request.headers.get("x-forwarded-proto") === "https"
    ? "https:" : received.protocol;
  // The self-hosted Next server can synthesize an internal hostname in request.url.
  return Boolean(parsed && parsed.origin === origin && parsed.host === host && parsed.protocol === protocol);
}

function importOrigin(value: string, path: string) {
  // Reject syntax the URL parser can discard before comparing the page identity.
  const parts = /^https:\/\/([^/@?#\\\s]+)(\/[^?#\\\s]*)?$/.exec(value);
  if (!parts || (parts[2] ?? "/") !== path) return null;
  const registration = validateTargetRegistration(value);
  if (!registration.valid) return null;
  const url = new URL(registration.url);
  const labels = registration.hostname.split(".");
  if (url.port || isIP(registration.hostname) || labels.length < 2 ||
      registration.hostname.length > 253 ||
      labels.some(label => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) return null;
  return url.href === url.origin + path ? url.origin : null;
}

async function readPageChecks(request: Request) {
  try {
    const rbac = await enforceRbac(request, ["ADMIN", "OPERATOR", "AUDITOR"]);
    if (!rbac.allowed) return rbac.errorResponse ?? apiError("Forbidden.", 403);
    const runs = new URL(request.url).searchParams.getAll("run");
    const run = runs[0] ?? null;
    if (runs.length > 1 || (run !== null && !/^[a-z0-9]{20,40}$/i.test(run))) {
      return apiError("Invalid run identifier.", 400);
    }
    const result = await getPageEvidence(rbac.auth.workspaceId, run);
    if (run && !result.selected) return apiError("Page check not found.", 404);
    return NextResponse.json(result);
  } catch {
    return apiError("Page checks could not be loaded.", 500);
  }
}

async function importPageCheck(request: Request) {
  try {
    const rbac = await enforceRbac(request, ["ADMIN", "OPERATOR"]);
    if (!rbac.allowed) return rbac.errorResponse ?? apiError("Forbidden.", 403);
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
      { status: 429, headers: { "Retry-After": String(limit.resetSeconds) } });
    const result = await savePageEvidence({ actorId: userId, workspaceId, requestKey: key.data, origin, evidence });
    if (result === undefined) return apiError("Choose an unchanged Veydris page evidence file.", 400);
    if (result === null) return apiError("This import key already belongs to different evidence.", 409);
    return NextResponse.json({ id: result.id }, { status: result.created ? 201 : 200 });
  } catch {
    return apiError("Page evidence could not be saved. Retry the same import.", 500);
  }
}

export async function GET(request: Request) {
  return noStore(await readPageChecks(request));
}

export async function POST(request: Request) {
  return noStore(await importPageCheck(request));
}
