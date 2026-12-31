// @vitest-environment jsdom
import { afterEach, expect, it } from "vitest";
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { LocalLaunchCheck } from "@/components/stress/LocalLaunchCheck";

afterEach(cleanup);
function phase(parallel: number, ms: number) {
  return { parallel, samples: Array.from({length:20}, (_, i) => ({ ms: i === 19 ? 900 : ms, status: 200 })) };
}
function upload(phases: unknown, size = 512) {
  const text = async () => JSON.stringify({format:"local-http-1", path:"/shop", started:new Date(0).toISOString(), phases});
  fireEvent.change(screen.getByLabelText("Local report"), {target:{files:[{size,text}]}});
}
it("compares nearest rank P95, clears stale advice and rejects incomplete evidence", async () => {
  render(<LocalLaunchCheck />);
  expect(screen.getByRole("link").getAttribute("href")).toBe("/launch-check.mjs");
  upload([phase(1, 30),phase(4,50)]);
  expect(await screen.findByText(/rose by 20 ms/)).toBeTruthy();
  upload([phase(1, 40),phase(4,30)]);
  expect(await screen.findByText(/No P95 increase/)).toBeTruthy();
  upload([phase(1,40)]);
  expect(await screen.findByRole("alert")).toBeTruthy();
  expect(screen.queryByRole("status")).toBeNull();
});
it.each(["timeout","connection","oversize",503,429,302])("reports stop reason %s without a latency verdict", async status => {
  render(<LocalLaunchCheck />);
  upload([{parallel:1,samples:[{ms:100,status}]}]);
  const result = await screen.findByRole("status");
  expect(result.textContent).toContain("Stopped (" + status + ")");
  expect(result.textContent).toContain("Incomplete phase");
});
it("discards invalid files and out-of-order reads", async () => {
  render(<LocalLaunchCheck />);
  const pending = Promise.withResolvers<string>();
  const input = screen.getByLabelText("Local report");
  fireEvent.change(input,{target:{files:[]}});
  fireEvent.change(input,{target:{files:[{size:100,text:()=>pending.promise}]}});
  upload([phase(1,20),phase(4,25)]);
  expect(await screen.findByRole("status")).toBeTruthy();
  await act(async () => pending.resolve("invalid"));
  expect(screen.queryByRole("alert")).toBeNull();
  for (const invalid of [[],[phase(4,2)],[phase(1,-3)],[{parallel:1,samples:[{ms:2,status:200}]}]]) {
    upload(invalid);
    expect(await screen.findByRole("alert")).toBeTruthy();
  }
  upload([],16385);
  expect(screen.getByRole("alert")).toBeTruthy();
});
