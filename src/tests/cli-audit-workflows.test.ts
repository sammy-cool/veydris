import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, expect, it, vi } from "vitest";
import { runCli } from "@/cli/index";

const directories: string[] = [];

function fixtureDirectory(root = os.tmpdir()) {
  const directory = fs.mkdtempSync(path.join(root, "veydris-audit-fixture-"));
  directories.push(directory);
  return directory;
}

afterEach(() => {
  vi.unstubAllGlobals();
  for (const directory of directories.splice(0)) fs.rmSync(directory, { recursive: true, force: true });
});

it("fails a misspelled audit path instead of reporting a clean audit", async () => {
  const missing = path.join(fixtureDirectory(), "missing");
  const report = path.join(path.dirname(missing), "report.json");
  const result = await runCli(["sast", "--dir", missing, "--format", "json", "--output", report]);
  expect(result.exitCode).toBe(1);
  expect(result.output).toContain("SAST directory");
  expect(result.output).toContain(missing);
  expect(fs.existsSync(report)).toBe(false);
});

it("excludes skipped test fixtures from the audited file count", async () => {
  const directory = fixtureDirectory(path.join(process.cwd(), "src/tests"));
  fs.writeFileSync(path.join(directory, "fixture.ts"), "export const ready = true;\n");
  const result = await runCli(["sast", "--dir", directory, "--format", "json"]);
  expect(result.exitCode).toBe(0);
  expect(JSON.parse(result.output)).toEqual({ totalFiles: 0, totalIssues: 0, issues: [] });
});

it("walks production sources, skips build output and reports offline dependency findings", async () => {
  const directory = fixtureDirectory();
  const fetch = vi.fn();
  vi.stubGlobal("fetch", fetch);
  for (const subdirectory of ["src", "src/lib", "dist", "node_modules"]) {
    fs.mkdirSync(path.join(directory, subdirectory));
    fs.writeFileSync(path.join(directory, subdirectory, "sample.ts"), "export const ready = true;\n");
  }
  fs.writeFileSync(path.join(directory, "src/lib/types.d.ts"), "export declare const ready: boolean;\n");
  fs.writeFileSync(path.join(directory, "package.json"), JSON.stringify({
    name: "fixture", dependencies: { lodash: "4.17.15", minimist: "1.2.0" },
  }));
  const report = path.join(directory, "report.json");
  const result = await runCli(["sast", "--dir", directory, "--format", "json", "--fail-on", "major", "--output", report]);
  expect(result.exitCode).toBe(1);
  expect(fs.readFileSync(report, "utf8")).toBe(result.output);
  const parsed = JSON.parse(result.output);
  expect(parsed.totalFiles).toBe(2);
  expect(parsed.issues).toEqual(expect.arrayContaining([expect.objectContaining({
    filePath: "package.json", category: "VULNERABILITY", title: expect.stringContaining("[OWASP A06]"),
  })]));
  const table = await runCli(["sast", "--dir", directory, "--format", "table"]);
  expect(table.output).toContain("Audited 2 source files");
  expect(table.output).toContain("Fix:");
  expect(fetch).not.toHaveBeenCalled();
});
