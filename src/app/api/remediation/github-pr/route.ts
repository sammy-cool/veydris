import { SOURCE_JSON_BYTES } from "@/lib/api/boundedJson";
import { NextResponse } from "next/server";
import { enforceRbac, type RbacCheckResult } from "@/lib/auth/rbac";
import { GitHubPrBot } from "@/lib/remediation/githubPrBot";
import { validateRequestAuth } from "@/lib/auth/apiKeyValidator";
import { repositoryScopeAllowed, validSha, validRepository, validFilePath } from "@/lib/remediation/githubRevision";
import { parseJsonBody } from "@/lib/api/apiResponse";

function optionalString(value: unknown): string | undefined {
  return typeof value === "string" ? value : undefined;
}

function liveAdmission(req: Request, auth: RbacCheckResult["auth"], repo: string, githubToken: unknown, expectedBaseSha: unknown, expectedFileSha: unknown): NextResponse | undefined {
  if (auth.source !== "internal_session" || auth.userRole !== "ADMIN" || !auth.userId || req.headers.get("origin") !== new URL(req.url).origin) {
    return NextResponse.json({ success: false, error: "Live repository writes require a current same-origin administrator session." }, { status: 403 });
  }
  if (!repositoryScopeAllowed(process.env.VEYDRIS_GITHUB_PR_SCOPES, auth.workspaceId, repo.trim())) {
    return NextResponse.json({ success: false, error: "Repository writes are not enabled for this workspace and repository." }, { status: 403 });
  }
  if (!validSha(expectedBaseSha) || !validSha(expectedFileSha) || typeof githubToken !== "string" || !githubToken.trim()) {
    return NextResponse.json({ success: false, error: "Live writes require a credential, reviewed base commit SHA and existing file blob SHA." }, { status: 400 });
  }
  return undefined;
}

function failedPrStatus(stage: string | undefined): number {
  return stage === "NOT_STARTED" ? 409 : 502;
}

export async function POST(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const parsedBody = await parseJsonBody<Record<string, unknown>>(req, undefined, SOURCE_JSON_BYTES);
    if (!parsedBody.ok) return parsedBody.response;
    const {
      repo,
      githubToken,
      baseBranch = "main",
      branchName,
      commitMessage,
      filePath,
      remediatedContent,
      prTitle = "[Security review] Reviewed replacement file",
      prBody = "## Reviewed replacement file\nCaller-supplied content; not a verified fix.",
      dryRun = true,
      expectedBaseSha,
      expectedFileSha,
    } = parsedBody.data;

    if (
      typeof repo !== "string" ||
      !validRepository(repo.trim())
    ) {
      return NextResponse.json(
        { success: false, error: "Valid 'repo' in 'owner/repo' format is required." },
        { status: 400 }
      );
    }

    const normalizedPath = typeof filePath === "string" ? filePath.replaceAll("\\", "/") : "";
    if (!validFilePath(normalizedPath)) {
      return NextResponse.json(
        { success: false, error: "An explicit relative repository 'filePath' is required, without traversal or control characters." },
        { status: 400 }
      );
    }

    if (typeof remediatedContent !== "string" || !remediatedContent.trim()) {
      return NextResponse.json(
        { success: false, error: "'remediatedContent' must contain the complete reviewed replacement file, not a diff or placeholder." },
        { status: 400 }
      );
    }

    if (typeof dryRun !== "boolean") {
      return NextResponse.json(
        { success: false, error: "'dryRun' must be a boolean." },
        { status: 400 }
      );
    }

    if (Buffer.byteLength(remediatedContent, "utf8") > 500_000) {
      return NextResponse.json(
        { success: false, error: "Remediation patch content exceeds 500KB limit." },
        { status: 413 }
      );
    }

    if (!dryRun) {
      const rejected = liveAdmission(req, rbac.auth, repo, githubToken, expectedBaseSha, expectedFileSha);
      if (rejected) return rejected;
    }
    const result = await GitHubPrBot.createSecurityPr({
      workspaceId: rbac.auth.workspaceId,
      repo: repo.trim(),
      actor: rbac.auth.userEmail || rbac.auth.keyName,
      githubToken: dryRun ? undefined : optionalString(githubToken),
      expectedBaseSha: optionalString(expectedBaseSha),
      expectedFileSha: optionalString(expectedFileSha),
      signal: req.signal,
      authorize: async () => {
        const current = await validateRequestAuth(req, { recordUsage: false });
        return current.authenticated && current.source === "internal_session" && current.userRole === "ADMIN"
          && Boolean(current.userId) && current.userId === rbac.auth.userId && current.workspaceId === rbac.auth.workspaceId;
      },
      baseBranch: optionalString(baseBranch) ?? "main",
      branchName: optionalString(branchName),
      commitMessage: optionalString(commitMessage),
      filePath: normalizedPath,
      remediatedContent,
      prTitle: optionalString(prTitle) ?? "[Security review] Reviewed replacement file",
      prBody: optionalString(prBody) ?? "## Reviewed replacement file\nCaller-supplied content; not a verified fix.",
      dryRun,
    });

    if (result.success) return NextResponse.json(result);
    return NextResponse.json(result, { status: failedPrStatus(result.stage) });
  } catch {
    return NextResponse.json(
      { success: false, error: "Failed to process PR creation request." },
      { status: 500 }
    );
  }
}
