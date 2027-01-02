import { expect, test } from "@playwright/test";
import { promisify } from "node:util";
import { execFile } from "node:child_process";
import { writeFile } from "node:fs/promises";

test("repeatable user checks fail on missing UI and reject invalid plans", async ({ baseURL }, info) => {
  const port = new URL(baseURL!).port;
  const run = (path:string) => promisify(execFile)(process.execPath, ["scripts/check-journey.mjs",port,path]);
  const good = await run("scripts/review-journey.json");
  expect(JSON.parse(good.stdout).checks).toEqual([{width:1280,passed:true,steps:3},{width:320,passed:true,steps:3}]);
  const file = info.outputPath("check.json");
  await writeFile(file,JSON.stringify({path:"/review", steps:[{see:"Missing heading for regression test"}]}));
  await expect(run(file)).rejects.toMatchObject({code:1, stdout:expect.stringContaining('"passed": false')});
  await writeFile(file,JSON.stringify({path:"//example.org", steps:[{see:"invalid"}]}));
  await expect(run(file)).rejects.toMatchObject({code:2});
});
