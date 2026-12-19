import { NextResponse } from "next/server";
import { enforceRbac } from "@/lib/auth/rbac";
import { isPrismaUniqueConstraintError } from "@/lib/api/apiResponse";
import { ConsentBodyError, readConsentBody } from "@/lib/api/consentBody";
import { controlHostname } from "@/lib/domain/targetControlPolicy";
import { consentView, parseConsentInput } from "@/lib/domain/targetConsentPolicy";
import { readControlScope } from "@/lib/repositories/targetControlRepository";
import { mutateConsent, readConsent } from "@/lib/repositories/targetConsentRepository";
import { checkPersistentRateLimit } from "@/lib/security/rateLimiter";

export const runtime = "nodejs";
const reply = (data: object, status = 200) => NextResponse.json(data, { status, headers: { "Cache-Control": "no-store, private" } });
const denied = () => reply({ error: "A current administrator session is required." }, 403);

async function context(req: Request) {
  const rbac = await enforceRbac(req, ["ADMIN"]);
  const auth = rbac.auth;
  if (!rbac.allowed || auth.source !== "internal_session" || !auth.userId || !auth.userEmail) return { ok: false, response: denied() } as const;
  const id = new URL(req.url).searchParams.get("targetId");
  if (!id || !/^[a-zA-Z0-9_-]{1,128}$/.test(id)) return { ok: false, response: reply({ error: "A registered target ID is required." }, 400) } as const;
  const scope = await readControlScope(id, auth.workspaceId);
  if (!scope) return { ok: false, response: reply({ error: "Target not found." }, 404) } as const;
  return { ok: true, scope, actor: { id: auth.userId, email: auth.userEmail } } as const;
}

export async function GET(req: Request) {
  try {
    const ctx = await context(req);
    if (!ctx.ok) return ctx.response;
    return reply(consentView(await readConsent(ctx.scope), ctx.scope, ctx.actor.id));
  } catch { return reply({ error: "Unable to read consent references." }, 500); }
}

type Context = Extract<Awaited<ReturnType<typeof context>>, { ok: true }>;

async function applyMutation(req: Request, ctx: Context) {
  const body = await readConsentBody(req);
  let input: ReturnType<typeof parseConsentInput>;
  try {
    input = parseConsentInput(body);
    if (input.action === "submit") controlHostname(ctx.scope.url);
  } catch (error) { return reply({ error: error instanceof Error ? error.message : "Invalid consent request." }, 400); }
  if (input.expectedUrl !== ctx.scope.url || input.expectedEnvironment !== ctx.scope.environment) return reply({ error: "Target scope changed. Refresh before retrying." }, 409);
  // Revocation must not be prevented by a spent submission/review quota.
  if (input.action !== "revoke") {
    const quota = await checkPersistentRateLimit(`target-consent:${ctx.scope.workspaceId}`, 10, 60_000, { failClosed: true });
    if (!quota.allowed) return reply({ error: "Too many requests. Try again later." }, 429);
  }
  const current = await context(req);
  if (!current.ok) return current.response;
  if (current.actor.id !== ctx.actor.id || current.scope.workspaceId !== ctx.scope.workspaceId || current.scope.url !== ctx.scope.url || current.scope.environment !== ctx.scope.environment || req.signal.aborted) return denied();
  if (!await mutateConsent(ctx.scope, input, current.actor)) return reply({ error: "Record changed, expired or cannot be reviewed by this administrator. Refresh before retrying." }, 409);
  return reply({ status: "RECORDED", executionAuthorization: "NOT_GRANTED" });
}

export async function POST(req: Request) {
  try {
    if (req.headers.get("origin") !== new URL(req.url).origin) return denied();
    const ctx = await context(req);
    if (!ctx.ok) return ctx.response;
    return await applyMutation(req, ctx);
  } catch (error) {
    if (error instanceof ConsentBodyError) return reply({ error: error.message }, error.status);
    if (isPrismaUniqueConstraintError(error) || (error && typeof error === "object" && "code" in error && error.code === "P2034")) return reply({ error: "Concurrent update. Refresh before retrying." }, 409);
    return reply({ error: "Unable to update consent references. Refresh before retrying." }, 500);
  }
}
