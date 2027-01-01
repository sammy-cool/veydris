// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { GitHubCommitCheck } from "@/app/dashboard/review/GitHubCommitCheck";
import type { GitHubCommitEvidence } from "@/lib/review/githubCommit";
import { observeNavigation } from "./fixtures/observe-navigation";

const sha = "a".repeat(40);
const commitUrl = "https://github.com/example/repo/commit/" + sha;
const evidence = {
  basis: "PUBLIC_GITHUB_COMMIT", repository: "example/repo", sha,
  checkedAt: "2027-01-01T12:00:00.000Z", checks: { state: "unavailable" },
} satisfies GitHubCommitEvidence;

function start(fetcher: typeof fetch) {
  vi.stubGlobal("fetch", fetcher);
  const received = vi.fn<(evidence?: GitHubCommitEvidence) => void>();
  const component = render(<GitHubCommitCheck targetId="project" commitUrl={commitUrl} onEvidence={received} />);
  fireEvent.click(screen.getByRole("button", { name: "Check commit and CI" }));
  return { received, component };
}

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

it("keeps the commit match visible when CI evidence is unavailable", async () => {
  const request = vi.fn<typeof fetch>().mockResolvedValue(Response.json(evidence));
  const received = vi.fn<(item?: GitHubCommitEvidence) => void>();
  vi.stubGlobal("fetch", request);
  render(<GitHubCommitCheck targetId="project" commitUrl={commitUrl} evidence={evidence} onEvidence={received} />);
  expect(screen.getByText(/GitHub check results were unavailable/)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Check GitHub again" }));
  await act(async () => {});
  expect(received).toHaveBeenLastCalledWith(evidence);
  expect(request).toHaveBeenCalledExactlyOnceWith("/api/review/github-commit", expect.objectContaining({
    method: "POST", body: JSON.stringify({ targetId: "project", commitUrl }), cache: "no-store",
  }));
});

it.each([
  [() => new Response("<html>gateway</html>", { status: 502 }), /Commit check unavailable/],
  [() => Response.json({ ...evidence, repository: "other/repo" }), /evidence did not match/],
  [() => Response.json({ ...evidence, sha: "b".repeat(40) }), /evidence did not match/],
] as const)("reports unusable responses and does not attach evidence", async (response, error) => {
  const { received } = start(vi.fn<typeof fetch>().mockResolvedValue(response()));
  expect((await screen.findByRole("alert")).textContent).toMatch(error);
  expect(received.mock.calls).toEqual([[undefined]]);
});

it("tells the reviewer when the request fails and permits retry", async () => {
  const request = vi.fn<typeof fetch>()
    .mockRejectedValueOnce(new Error("network failure"))
    .mockResolvedValueOnce(Response.json(evidence));
  const { received } = start(request);
  expect((await screen.findByRole("alert")).textContent).toContain("Could not reach");
  fireEvent.click(screen.getByRole("button", { name: "Check commit and CI" }));
  await act(async () => {});
  expect(received).toHaveBeenLastCalledWith(evidence);
  expect(screen.queryByRole("alert")).toBeNull();
});

it("sends a rejected session through review reauthentication", async () => {
  const assign = observeNavigation();
  start(vi.fn<typeof fetch>().mockResolvedValue(new Response(null, { status: 401 })));
  await act(async () => {});
  expect(assign).toHaveBeenCalledExactlyOnceWith("/review/session");
});

it("aborts and ignores a late unauthorized response when the review changes", async () => {
  const assign = observeNavigation();
  const pending = Promise.withResolvers<Response>();
  const request = vi.fn<typeof fetch>().mockReturnValue(pending.promise);
  const { received, component } = start(request);
  component.unmount();
  expect(request.mock.calls[0][1]?.signal?.aborted).toBe(true);
  await act(async () => pending.resolve(new Response(null, { status: 401 })));
  expect(assign).not.toHaveBeenCalled();
  expect(received.mock.calls).toEqual([[undefined]]);
});

it("distinguishes no recorded checks from unavailable results", () => {
  const empty: GitHubCommitEvidence = { ...evidence, checks: { state: "available", total: 0, runs: [] } };
  render(<GitHubCommitCheck targetId="project" commitUrl={commitUrl} evidence={empty} onEvidence={vi.fn()} />);
  expect(screen.getByText("GitHub returned no check runs for this commit.")).toBeTruthy();
  expect(screen.queryByText(/check results were unavailable/)).toBeNull();
});

it("labels truncated evidence and keeps a timed out check ahead of passing and in-progress checks", () => {
  const runs = Array.from({ length: 10 }, (_, i) => ({
    id: i + 1, name: `Check ${i + 1}`, status: "in_progress", conclusion: null,
  }) as const);
  const partial: GitHubCommitEvidence = {
    ...evidence,
    checks: {
      state: "available", total: 12,
      runs: [
        { id: 1, name: "Build", status: "completed", conclusion: "success" },
        { id: 2, name: "Browser test", status: "completed", conclusion: "timed_out" },
        ...runs.slice(2),
      ],
    },
  };
  render(<GitHubCommitCheck targetId="project" commitUrl={commitUrl} evidence={partial} onEvidence={vi.fn()} />);
  expect(screen.getByText("Review first:").parentElement?.textContent).toContain("Browser test · timed out");
  expect(screen.getByText("See GitHub checks (10 of 12)")).toBeTruthy();
  expect(screen.getByText("Check 3 · in progress")).toBeTruthy();
});
