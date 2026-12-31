// @vitest-environment jsdom
import { afterEach, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import ReviewPage from "@/app/review/page";
import { assess, releaseReviewMarkdown, review, type Evidence } from "@/lib/stress/localReview";

afterEach(() => { cleanup(); vi.restoreAllMocks(); vi.unstubAllGlobals(); });
function report(time: number, ms: number, path = "/catalog") {
  return JSON.stringify({ format:"local-http-1", path, started:new Date(time).toISOString(),
    phases:[1,4].map(parallel => ({parallel, samples:Array.from({length:20}, () => ({status:200,ms}))})) });
}
const evidence: Evidence = { goal:"change", current:review(report(2,40)), baseline:review(report(1,30)),
  limit:40, matched:true, outcome:"passed", journey:"Add item", observation:"Cart contains one" };
it("keeps missing checks distinct from failures and noise", () => {
  expect(assess(evidence).verdict).toBe("Repeat the slower run");
  expect(assess({...evidence, limit:39}).blockers).toHaveLength(2);
  expect(assess({...evidence, current:review(report(3,30))}).verdict).toBe("Local criteria met");
  expect(assess({...evidence, goal:"launch", observation:" "}).verdict).toBe("Evidence missing");
  expect(assess({...evidence, current:undefined, outcome:"failed"}).verdict).toBe("Fix before proceeding");
  const stopped = review(JSON.stringify({format:"local-http-1", path:"/", started:new Date(0).toISOString(),
    phases:[{parallel:1,samples:[{status:503,ms:5}]}]}));
  expect(assess({...evidence,current:stopped}).blockers[0]).toContain("503");
  for (const baseline of [undefined, stopped, evidence.current, review(report(1,20,"/other")), review(report(3,10))]) {
    expect(assess({...evidence,baseline}).verdict).toBe("Evidence missing");
    expect(assess({...evidence,baseline}).deltas).toEqual([]);
  }
});
const click = (name:string) => fireEvent.click(screen.getByRole("button",{name}));
const set = (label:string,value:string) => fireEvent.change(screen.getByLabelText(label),{target:{value}});
function select(label:string, ...files:unknown[]) {
  fireEvent.change(screen.getByLabelText(label), {target:{files}});
}
const file = (time:number, ms:number) => ({ size:1000, text:async()=>report(time,ms) });
it("revokes old measurements, compares matching builds, exports and invalidates a changed observation", async () => {
  render(<ReviewPage />);
  click("Check a first release");
  click("Verify a change");
  select("Earlier report");
  select("Earlier report",{size:20000});
  expect(screen.getByRole("alert")).toBeTruthy();
  const stale = Promise.withResolvers<string>();
  select("Earlier report",{size:10,text:()=>stale.promise});
  select("Earlier report",file(1,30));
  select("Local report",file(2,40));
  fireEvent.click(await screen.findByRole("checkbox"));
  await act(async () => stale.resolve("bad"));
  expect(screen.queryByRole("alert")).toBeNull();
  set("Maximum P95 (ms)","40");
  set("Task and expected result","Cart should contain one item");
  set("What actually happened","One item");
  set("Your browser check","passed");
  expect(screen.getByText("Repeat the slower run")).toBeTruthy();
  const create = vi.fn(()=> "blob:review");
  const revoke = vi.fn();
  vi.stubGlobal("URL", {createObjectURL:create,revokeObjectURL:revoke});
  vi.spyOn(HTMLAnchorElement.prototype,"click").mockImplementation(()=>{});
  vi.useFakeTimers();
  try {
    click("Download review and remaining checks");
    vi.advanceTimersByTime(1000);
    expect(revoke).toHaveBeenCalledWith("blob:review");
    set("Maximum P95 (ms)","");
    click("Download review and remaining checks");
    expect(create).toHaveBeenCalledTimes(2);
  } finally { vi.useRealTimers(); }
  select("Local report", file(3,20));
  await screen.findByText(/1970-01-01T00:00:00.003Z/);
  expect((screen.getByLabelText("Your browser check") as HTMLSelectElement).value).toBe("unknown");
  const pending = Promise.withResolvers<string>();
  select("Earlier report",{size:10,text:()=>pending.promise});
  click("Investigate a slowdown");
  await act(async()=>pending.resolve(report(1,10)));
  expect(screen.queryByRole("checkbox")).toBeNull();
});

it("shows a faster build with a negative delta and accepts an exact budget", async () => {
  render(<ReviewPage />);
  click("Investigate a slowdown");
  select("Local report", file(2, 20));
  select("Earlier report", file(1, 40));
  fireEvent.click(await screen.findByRole("checkbox"));
  expect(screen.getAllByText(/40 → 20 ms \(-20 ms\)/)).toHaveLength(2);
  set("Maximum P95 (ms)", "20");
  set("Task and expected result", "List shows the saved item");
  set("What actually happened", "Item remained after refresh");
  set("Your browser check", "passed");
  expect(screen.getByText("Local criteria met")).toBeTruthy();
});

it("shares comparable measurements and findings without including private fields", () => {
  const sample = { ...evidence, limit: 20, outcome: "failed" as const,
    journey: "Private checkout", observation: "Internal record 1234" };
  const summary = releaseReviewMarkdown(sample, assess(sample));
  expect(summary).toContain("Fix before proceeding");
  expect(summary).toContain("| 4 | 20/20 | 40 ms | 30 ms | +10 ms |");
  expect(summary).toContain("Fix the failed user journey");
  expect(summary).not.toMatch(/Private checkout|Internal record|\/catalog|1970/);
  const unconfirmed = { ...sample, matched: false };
  expect(releaseReviewMarkdown(unconfirmed, assess(unconfirmed))).toContain("| 4 | 20/20 | 40 ms | — | — |");
  const missing = { ...evidence, current: undefined, limit: 0, observation: "" };
  const missingSummary = releaseReviewMarkdown(missing, assess(missing));
  expect(missingSummary).toContain("**Missing evidence**");
  expect(missingSummary).toContain("Browser check (reported by reviewer): Not verified");
  expect(missingSummary).not.toContain("| Requests at once");
  const stopped = review(JSON.stringify({ format: "local-http-1", path: "/catalog", started: new Date(2).toISOString(),
    phases: [{ parallel: 1, samples: [{ status: "connection", ms: 0 }] }] }));
  const stoppedEvidence = { ...evidence, current: stopped };
  expect(releaseReviewMarkdown(stoppedEvidence, assess(stoppedEvidence))).toContain("| 1 | 0/1 | — | — | — |");
  const faster = { ...evidence, current: review(report(2, 20)) };
  const fasterSummary = releaseReviewMarkdown(faster, assess(faster));
  expect(fasterSummary).toContain("| 1 | 20/20 | 20 ms | 30 ms | -10 ms |");
  expect(fasterSummary).toContain("Browser check (reported by reviewer): Matched expectation");
});

it("copies the displayed Markdown and leaves it selectable when clipboard access fails", async () => {
  const writeText = vi.fn().mockResolvedValueOnce(undefined).mockRejectedValueOnce(new Error("denied"));
  vi.stubGlobal("navigator", { clipboard: { writeText } });
  render(<ReviewPage />);
  const summary = screen.getByText("Share in a pull request");
  if (summary.parentElement instanceof HTMLDetailsElement) summary.parentElement.open = true;
  const field = screen.getByLabelText("Review Markdown") as HTMLTextAreaElement;
  expect(field.readOnly).toBe(true);
  click("Copy Markdown");
  await screen.findByText("Markdown copied.");
  expect(writeText).toHaveBeenCalledWith(field.value);
  set("Maximum P95 (ms)", "25");
  expect(screen.queryByText("Markdown copied.")).toBeNull();
  click("Copy Markdown");
  await screen.findByText("Select and copy the Markdown from the field above.");
  expect(field.value).toContain("P95 limit: 25 ms");
});
