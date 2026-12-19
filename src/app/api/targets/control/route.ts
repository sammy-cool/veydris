import { NextResponse } from "next/server";
import { enforceRbac } from "@/lib/auth/rbac";
import { controlDnsAllowed, controlHostname, controlState, controlView } from "@/lib/domain/targetControlPolicy";
import { issueControlChallenge, readControlChallenge, readControlScope, recordControlObservation, revokeControlChallenge } from "@/lib/repositories/targetControlRepository";
import { observeDnsControl } from "@/lib/security/controlDns";
import { checkPersistentRateLimit } from "@/lib/security/rateLimiter";

export const runtime = "nodejs";
const allowlist = () => process.env.VEYDRIS_OWNERSHIP_DNS_HOSTS;
const reply = (data: object, status = 200) => NextResponse.json(data, { status, headers: { "Cache-Control": "no-store, private" } });
const denied = () => reply({ error: "A current administrator session is required." }, 403);

async function admin(req: Request) {
  const rbac = await enforceRbac(req, ["ADMIN"]);
  return rbac.allowed && rbac.auth.source === "internal_session" && rbac.auth.userId && rbac.auth.userEmail ? rbac.auth : null;
}

function targetId(req: Request) {
  const id = new URL(req.url).searchParams.get("targetId");
  return id && /^[a-zA-Z0-9_-]{1,128}$/.test(id) ? id : null;
}

async function context(req: Request) {
  const auth = await admin(req);
  if (!auth) return { ok: false, response: denied() } as const;
  const id = targetId(req);
  if (!id) return { ok: false, response: reply({ error: "A registered target ID is required." }, 400) } as const;
  const scope = await readControlScope(id, auth.workspaceId);
  if (!scope) return { ok: false, response: reply({ error: "Target not found." }, 404) } as const;
  return { ok: true, auth, scope, actor: auth.userEmail! } as const;
}

export async function GET(req: Request) {
  try {
    const ctx = await context(req);
    if (!ctx.ok) return ctx.response;
    const challenge = await readControlChallenge(ctx.scope);
    if (challenge) return reply(controlView(challenge, ctx.scope, allowlist()));
    return reply({ status: "NOT_ISSUED", executionAuthorization: "NOT_GRANTED" });
  } catch {
    return reply({ error: "Unable to read target control evidence." }, 500);
  }
}

type Context = Extract<Awaited<ReturnType<typeof context>>, { ok: true }>;

async function checkDns(req: Request, ctx: Context) {
  const challenge = await readControlChallenge(ctx.scope);
  if (!challenge || controlState(challenge, ctx.scope) !== "PENDING") return reply({ error: "A current pending challenge is required." }, 409);
  if (controlHostname(ctx.scope.url) !== challenge.hostname || !controlDnsAllowed(challenge.hostname, allowlist())) return reply({ error: "DNS observation is not enabled for this hostname." }, 409);
  const quota = await checkPersistentRateLimit(`target-control:${ctx.scope.workspaceId}`, 5, 60_000, { failClosed: true });
  if (!quota.allowed) return reply({ error: "Too many verification requests. Try again later." }, 429);
  let matched: boolean;
  try {
    matched = await observeDnsControl(challenge.hostname, challenge.nonce, allowlist());
  } catch {
    return reply({ error: "DNS observation unavailable. No control evidence recorded." }, 503);
  }
  if (!matched) return reply({ error: "Challenge record was not observed. No control evidence recorded." }, 409);
  const current = await admin(req);
  if (!current || current.workspaceId !== ctx.scope.workspaceId || current.userId !== ctx.auth.userId) return denied();
  if (!await recordControlObservation(ctx.scope, challenge, ctx.actor)) return reply({ error: "Challenge expired, was replaced or scope changed." }, 409);
  return reply({ status: "DNS_CONTROL_OBSERVED", executionAuthorization: "NOT_GRANTED" });
}

export async function POST(req: Request) {
  try {
    // Browser-session mutations require a same-origin request; no bearer or cross-origin writes.
    if (req.headers.get("origin") !== new URL(req.url).origin) return denied();
    const ctx = await context(req);
    if (!ctx.ok) return ctx.response;
    const action = new URL(req.url).searchParams.get("action");
    if (action === "check") return await checkDns(req, ctx);
    if (action === "issue") {
      try { controlHostname(ctx.scope.url); } catch { return reply({ error: "A supported HTTPS DNS hostname is required." }, 400); }
      const quota = await checkPersistentRateLimit(`target-control-mutation:${ctx.scope.workspaceId}`, 10, 60_000, { failClosed: true });
      if (!quota.allowed) return reply({ error: "Too many requests. Try again later." }, 429);
      return reply(controlView(await issueControlChallenge(ctx.scope, ctx.actor), ctx.scope, allowlist()), 201);
    }
    if (action === "revoke") {
      const challenge = await readControlChallenge(ctx.scope);
      if (!challenge || !await revokeControlChallenge(ctx.scope, challenge, ctx.actor)) return reply({ error: "No current challenge to revoke." }, 409);
      return reply({ status: "REVOKED", executionAuthorization: "NOT_GRANTED" });
    }
    return reply({ error: "Choose issue, check or revoke." }, 400);
  } catch {
    return reply({ error: "Unable to update target control evidence." }, 500);
  }
}
