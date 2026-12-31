// @vitest-environment jsdom
import { afterEach, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { WorkspaceReview } from "@/app/dashboard/review/WorkspaceReview";
import WorkspaceReviewPage from "@/app/dashboard/review/page";
import { validateRequestAuth } from "@/lib/auth/apiKeyValidator";
import { prisma } from "@/lib/db/prisma";

vi.mock("next/headers", () => ({headers: async () => new Headers()}));
vi.mock("next/navigation", () => ({redirect: (path:string) => {throw Error(path);}}));
vi.mock("@/components/layout/TopHeader", () => ({TopHeader: () => null}));
vi.mock("@/lib/auth/apiKeyValidator", () => ({validateRequestAuth: vi.fn()}));
vi.mock("@/lib/db/prisma", () => ({prisma:{target:{findMany:vi.fn()}}}));
afterEach(()=>{cleanup();vi.resetAllMocks();});
const target = {id:"one",name:"Cart",environment:"staging"};
it("does not read private inventory without a validated workspace session", async () => {
  for (const source of ["api_key","unauthenticated","internal_session"] as const) {
    vi.mocked(validateRequestAuth).mockResolvedValue({authenticated:source!=="unauthenticated",source,workspaceId:""});
    await expect(WorkspaceReviewPage({ searchParams: Promise.resolve({}) })).rejects.toThrow("/review/session");
  }
  expect(prisma.target.findMany).not.toHaveBeenCalled();
});
it("only selects labels from the current workspace and supports an empty inventory",async()=>{
  vi.mocked(validateRequestAuth).mockResolvedValue({authenticated:true,source:"internal_session",workspaceId:"a"});
  vi.mocked(prisma.target.findMany).mockResolvedValue([]);
  render(await WorkspaceReviewPage({ searchParams: Promise.resolve({}) }));
  expect(prisma.target.findMany).toHaveBeenCalledWith(expect.objectContaining({where:{workspaceId:"a"},select:{id:true,name:true,environment:true}}));
  expect(screen.getByText(/No registered applications/)).toBeTruthy();
});
it("rejects misleading commit links and clears the old task on scope change",()=>{
  render(<WorkspaceReview targets={[target]} />);
  const start = () => fireEvent.click(screen.getByText("Start workspace review"));
  fireEvent.change(screen.getByLabelText("Registered application"),{target:{value:"one"}});
  const change = (value:string) => fireEvent.change(screen.getByLabelText(/GitHub commit URL/),{target:{value}});
  const commit = "https://github.com/example/.github/commit/"+"a".repeat(40);
  for (const invalid of [commit+"?token=secret",commit.replace(".github", "."),commit.replace(".github", ".."),commit.replace("github.com","github.com.example"),"https://github.com/example/app"]) {
    change(invalid); start();
    expect(screen.getByRole("alert")).toBeTruthy();
  }
  change(commit); start();
  expect(screen.getByText(/View supplied commit/).getAttribute("href")).toBe(commit);
  fireEvent.change(screen.getByLabelText("Task and expected result"),{target:{value:"Old app"}});
  fireEvent.click(screen.getByText("Clear and start over"));
  start();
  expect(screen.queryByText(/View supplied commit/)).toBeNull();
  expect(screen.queryByDisplayValue("Old app")).toBeNull();
});

it("bounds each page of workspace labels and links to adjacent pages", async () => {
  vi.mocked(validateRequestAuth).mockResolvedValue({ authenticated: true, source: "internal_session", workspaceId: "a" });
  const labels = Array.from({ length: 51 }, (_, i) => ({ ...target, id: String(i) }));
  vi.mocked(prisma.target.findMany).mockResolvedValue(labels as Awaited<ReturnType<typeof prisma.target.findMany>>);
  render(await WorkspaceReviewPage({ searchParams: Promise.resolve({ page: "2" }) }));
  expect(prisma.target.findMany).toHaveBeenCalledWith(expect.objectContaining({ take: 51, skip: 50, where: { workspaceId: "a" } }));
  expect(screen.getAllByRole("option")).toHaveLength(51);
  expect(screen.getByText("More applications").getAttribute("href")).toBe("?page=3");
  expect(screen.getByText("Previous applications").getAttribute("href")).toBe("?page=1");
});

it.each([true, false])("handles the current cookie at the review redirect (valid=%s)", async valid => {
  const { GET } = await import("@/app/review/session/route");
  vi.mocked(validateRequestAuth).mockResolvedValue({
    authenticated: valid, source: valid ? "internal_session" : "unauthenticated", workspaceId: "a",
  });
  const response = await GET(new Request("https://example.test/review/session", {
    headers: { cookie: "veydris_session=rejected", authorization: "Bearer unrelated" },
  }));
  const [checked] = vi.mocked(validateRequestAuth).mock.calls[0];
  expect(checked.headers.has("authorization")).toBe(false);
  expect(response.headers.get("cache-control")).toContain("no-store");
  const destination = new URL(response.headers.get("location")!);
  if (valid) {
    expect(destination.pathname).toBe("/dashboard/review");
    expect(response.headers.has("set-cookie")).toBe(false);
  } else {
    expect(destination.pathname).toBe("/login");
    expect(destination.searchParams.get("from")).toBe("/dashboard/review");
    expect(response.headers.get("set-cookie")).toContain("Max-Age=0");
  }
});
