import { NextResponse } from "next/server";
import { z } from "zod";
import { enforceRbac } from "@/lib/auth/rbac";
import { parseJsonBody } from "@/lib/api/apiResponse";
import { targetExistsById } from "@/lib/repositories/targetRepository";
import { repositoryScopeAllowed } from "@/lib/remediation/githubRevision";
import { githubCommitReference } from "@/lib/review/githubCommit";
import { GitHubCommitLookupError, lookUpPublicCommit } from "@/lib/review/githubCommitLookup";
import { checkPersistentRateLimit } from "@/lib/security/rateLimiter";

const inputSchema = z.strictObject({ targetId: z.string().min(1).max(128), commitUrl: z.string().max(260) });

function reply(body: object, status = 200, headers?: Record<string, string>) {
  return NextResponse.json(body, { status, headers: { "Cache-Control": "private, no-store", ...headers } });
}

export async function POST(request: Request) {
  try {
    const { allowed, auth, errorResponse } = await enforceRbac(request, ["ADMIN", "OPERATOR", "AUDITOR"]);
    if (!allowed) return errorResponse!;
    if (auth.source !== "internal_session" || !auth.userId || request.headers.get("origin") !== new URL(request.url).origin) {
      return reply({ error: "Open the workspace review in a current browser session to check this commit." }, 403);
    }
    const body = await parseJsonBody(request, undefined, 4096);
    if (!body.ok) return body.response;
    const input = inputSchema.safeParse(body.data);
    if (!input.success) return reply({ error: "Select a workspace application and supply its GitHub commit URL." }, 400);
    const reference = githubCommitReference(input.data.commitUrl);
    if (!reference) return reply({ error: "Supply a GitHub commit link with the full 40-character SHA." }, 400);
    if (!repositoryScopeAllowed(process.env.VEYDRIS_GITHUB_EVIDENCE_SCOPES, auth.workspaceId, reference.repository)) {
      return reply({ error: "Commit lookups are not enabled for this workspace and repository. Ask your deployment administrator." }, 403);
    }
    if (!await targetExistsById(input.data.targetId, auth.workspaceId)) {
      return reply({ error: "This application is no longer registered in your workspace." }, 404);
    }
    const limit = await checkPersistentRateLimit(`review-github:${auth.workspaceId}`, 5, 60_000, { failClosed: true });
    if (!limit.allowed) {
      return reply({ error: "Too many commit checks. Wait before trying again." }, 429, { "Retry-After": String(limit.resetSeconds) });
    }

    return reply(await lookUpPublicCommit(reference, request.signal));
  } catch (error) {
    if (error instanceof GitHubCommitLookupError) return reply({ error: error.message }, error.status);
    return reply({ error: "The commit check is unavailable. Try again later." }, 503);
  }
}
