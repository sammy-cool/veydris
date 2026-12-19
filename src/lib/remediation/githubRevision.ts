import { readBoundedJsonObject } from "../api/boundedJson";

export interface RevisionRequest {
  workspaceId?: string;
  repo: string;
  baseBranch: string;
  branchName: string;
  filePath: string;
  remediatedContent: string;
  commitMessage: string;
  prTitle: string;
  prBody: string;
  githubToken?: string;
  expectedBaseSha?: string;
  expectedFileSha?: string;
}

export type WriteStage = "NOT_STARTED" | "BRANCH_REQUESTED" | "BRANCH_CREATED" | "COMMIT_REQUESTED" | "COMMITTED" | "PR_REQUESTED" | "PR_CREATED";
export interface RevisionResult {
  success: boolean;
  stage: WriteStage;
  branchName: string;
  commitSha?: string;
  prNumber?: number;
  prUrl?: string;
  error?: string;
}

export function validRepository(repo: string): boolean {
  return repo.length <= 120 && /^[A-Za-z0-9_-]+\/[A-Za-z0-9._-]+$/.test(repo)
    && ![".", ".."].includes(repo.split("/")[1]);
}
export function validFilePath(path: string): boolean {
  return path.trim().length > 0 && path.length <= 500 && !/^[A-Za-z]:/.test(path)
    && !/[\u0000-\u001f\u007f\\]/.test(path)
    && path.split("/").every(part => part && part !== "." && part !== "..");
}
export function validBranch(branch: string): boolean {
  return branch.length <= 200 && /^[A-Za-z0-9][A-Za-z0-9/_-]*(?:\.[A-Za-z0-9/_-]+)*$/.test(branch)
    && !branch.includes("..") && !branch.includes("@{")
    && branch.split("/").every(part => part && !part.startsWith(".") && !part.endsWith(".lock"));
}
export function validSha(value: unknown): value is string {
  return typeof value === "string" && /^[0-9a-f]{40}$/.test(value);
}
export function repositoryScopeAllowed(config: string | undefined, workspaceId: string | undefined, repo: string): boolean {
  if (!workspaceId || !validRepository(repo)) return false;
  return (config ?? "").split(",").some(entry => {
    const [workspace, repository, extra] = entry.trim().split(":");
    return extra === undefined && workspace === workspaceId && repository?.toLowerCase() === repo.toLowerCase();
  });
}
export function validateRevisionInput(input: RevisionRequest): string | undefined {
  if (!validRepository(input.repo)) return "Invalid repository. Expected 'owner/repo'.";
  if (!validFilePath(input.filePath)) return "Invalid relative file path; traversal and control characters are prohibited.";
  if (!validBranch(input.baseBranch) || !validBranch(input.branchName)) return "Invalid branch name.";
  if (input.baseBranch === input.branchName) return "The remediation branch must be different from the base branch.";
  if (!input.remediatedContent.trim() || Buffer.byteLength(input.remediatedContent, "utf8") > 500_000) return "Provide a complete reviewed replacement file up to 500 KB.";
  if (!input.prTitle.trim() || input.prTitle.length > 200 || input.prBody.length > 10_000 || input.commitMessage.length > 200) return "Invalid PR or commit metadata.";
  return undefined;
}
function requiredRevision(input: RevisionRequest): boolean {
  return validSha(input.expectedBaseSha) && validSha(input.expectedFileSha);
}
function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("Unexpected GitHub response.");
  return value as Record<string, unknown>;
}
class RevisionError extends Error {}
function assertResponse(condition: unknown, message: string): asserts condition {
  if (!condition) throw new RevisionError(message);
}
function validatedPrUrl(value: unknown, repo: string, number: number): string {
  const expected = `https://github.com/${repo}/pull/${number}`;
  assertResponse(typeof value === "string" && value.toLowerCase() === expected.toLowerCase(), "Unexpected pull request URL.");
  return expected;
}

/** No redirects or retries. Bound both headers and body; never expose provider errors or tokens. */
async function githubJson(path: string, token: string, signal: AbortSignal, method = "GET", body?: object) {
  const requestSignal = AbortSignal.any([signal, AbortSignal.timeout(6_000)]);
  const res = await fetch(`https://api.github.com${path}`, {
    method, signal: requestSignal, redirect: "error", credentials: "omit", cache: "no-store",
    headers: { Authorization: `Bearer ${token}`, Accept: "application/vnd.github+json", "Content-Type": "application/json", "X-GitHub-Api-Version": "2022-11-28" },
    ...(body ? { body: JSON.stringify(body) } : {}),
  });
  if (!res.ok) {
    void res.body?.cancel().catch(() => {});
    throw new RevisionError(`GitHub ${method} request failed (HTTP ${res.status}).`);
  }
  return readBoundedJsonObject({ headers: res.headers, body: res.body, bodyUsed: res.bodyUsed, signal: requestSignal }, 2 * 1024 * 1024, 6_000);
}

async function checkAuthorization(authorize: () => Promise<boolean>, signal: AbortSignal) {
  signal.throwIfAborted();
  let stop = () => {};
  try {
    const denied = new Promise<false>(resolve => {
      stop = () => resolve(false);
      signal.addEventListener("abort", stop, { once: true });
    });
    const allowed = await Promise.race([authorize(), denied]);
    assertResponse(allowed && !signal.aborted, "Repository authorization no longer valid.");
  } finally { signal.removeEventListener("abort", stop); }
}

let active = false;
export async function executeRevisionPr(input: RevisionRequest, options: {
  authorize: () => Promise<boolean>;
  parentSignal?: AbortSignal;
}): Promise<RevisionResult> {
  const result: RevisionResult = { success: false, stage: "NOT_STARTED", branchName: input.branchName };
  const invalid = validateRevisionInput(input);
  if (invalid) return { ...result, error: invalid };
  if (!requiredRevision(input)) return { ...result, error: "Reviewed base commit and file blob SHAs are required." };
  const token = input.githubToken?.trim();
  if (!token || token.length > 512 || /\s/.test(token)) return { ...result, error: "An explicit valid-format GitHub credential is required." };
  if (!repositoryScopeAllowed(process.env.VEYDRIS_GITHUB_PR_SCOPES, input.workspaceId, input.repo)) return { ...result, error: "Repository writes are not enabled for this workspace and repository." };
  if (active) return { ...result, error: "Repository write capacity is busy. Inspect current operations before retrying." };
  active = true;
  const deadline = AbortSignal.timeout(30_000);
  const signal = options.parentSignal ? AbortSignal.any([deadline, options.parentSignal]) : deadline;
  const repoPath = `/repos/${input.repo.split("/").map(encodeURIComponent).join("/")}`;
  const filePath = `${repoPath}/contents/${input.filePath.split("/").map(encodeURIComponent).join("/")}`;
  const branchRef = `${repoPath}/git/ref/heads/${encodeURIComponent(input.branchName)}`;
  const request = (path: string, method?: string, body?: object) => githubJson(path, token, signal, method, body);
  const authorize = () => checkAuthorization(async () => repositoryScopeAllowed(process.env.VEYDRIS_GITHUB_PR_SCOPES, input.workspaceId, input.repo) && await options.authorize(), signal);
  try {
    await authorize();
    const base = await request(`${repoPath}/git/ref/heads/${encodeURIComponent(input.baseBranch)}`);
    assertResponse(base.ref === `refs/heads/${input.baseBranch}` && object(base.object).sha === input.expectedBaseSha, "Base branch no longer matches the reviewed commit.");
    const file = await request(`${filePath}?ref=${input.expectedBaseSha}`);
    assertResponse(file.type === "file" && file.path === input.filePath && file.sha === input.expectedFileSha, "Existing file does not match the reviewed blob.");
    await authorize();
    result.stage = "BRANCH_REQUESTED";
    const created = await request(`${repoPath}/git/refs`, "POST", { ref: `refs/heads/${input.branchName}`, sha: input.expectedBaseSha });
    assertResponse(created.ref === `refs/heads/${input.branchName}` && object(created.object).sha === input.expectedBaseSha, "Unexpected branch creation response.");
    result.stage = "BRANCH_CREATED";
    const head = await request(branchRef);
    assertResponse(head.ref === `refs/heads/${input.branchName}` && object(head.object).sha === input.expectedBaseSha, "New branch no longer matches the reviewed commit.");
    await authorize();
    result.stage = "COMMIT_REQUESTED";
    const updated = await request(filePath, "PUT", { message: input.commitMessage, content: Buffer.from(input.remediatedContent).toString("base64"), branch: input.branchName, sha: input.expectedFileSha });
    const sha = object(updated.commit).sha;
    assertResponse(validSha(sha), "Unexpected commit response.");
    result.commitSha = sha;
    result.stage = "COMMITTED";
    await authorize();
    result.stage = "PR_REQUESTED";
    const pr = await request(`${repoPath}/pulls`, "POST", { title: input.prTitle, body: input.prBody, head: input.branchName, base: input.baseBranch, draft: true });
    const number = pr.number;
    assertResponse(typeof number === "number" && Number.isSafeInteger(number) && number > 0 && pr.draft === true, "Unexpected draft pull request response.");
    result.prUrl = validatedPrUrl(pr.html_url, input.repo, number);
    result.prNumber = number;
    result.stage = "PR_CREATED";
    return { ...result, success: true };
  } catch (error) {
    const reason = error instanceof RevisionError ? error.message : "Repository operation stopped.";
    return { ...result, error: `${reason} Review the reported stage and inspect GitHub before retrying; a requested write may have succeeded.` };
  } finally { active = false; }
}
