import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
const strict = "test:coverage:release";
const stages = ["doctor", "audit:dependencies", "test:smoke", "test:recovery", strict,
  "format:check", "typecheck", "lint", "scan:self", "build:verification", "test:e2e", "regression:container"];
const metrics = ["lines", "branches", "functions", "statements"];

export function rankCoverage(summary, base = root) {
  const { total, ...files } = summary;
  function missing(row) {
    return Object.fromEntries(metrics.map(key => {
      const { total: count, covered } = row[key];
      if (!Number.isSafeInteger(count) || !Number.isSafeInteger(covered) || covered < 0 || covered > count) {
        throw new Error("Invalid coverage counts");
      }
      return [key, count - covered];
    }));
  }
  const gaps = Object.entries(files).map(([file, row]) => ({
    file: path.relative(base, file).split(path.sep).join("/"), ...missing(row),
  }));
  if (!gaps.length) throw new Error("Empty coverage report");
  const remaining = missing(total);
  for (const key of metrics) {
    if (gaps.reduce((sum, row) => sum + row[key], 0) !== remaining[key]) throw new Error("Coverage totals disagree");
  }
  return { total, remaining, files: gaps.length,
    gaps: gaps.filter(row => metrics.some(key => row[key] > 0))
      .sort((a,b) => b.lines - a.lines || b.branches - a.branches || a.file.localeCompare(b.file)) };
}

export function verify({ run, readSummary, save, live = false }) {
  const report = { startedAt: new Date().toISOString(), passed: false, checks: [] };
  save(report);
  for (const stage of [...stages, ...(live ? ["smoke:live"] : [])]) {
    const item = { stage, status: "failed" };
    report.checks.push(item);
    if (stage === "test:e2e" && !report.checks.some(c => c.stage === "build:verification" && c.status === "passed")) {
      item.status = "blocked";
      item.reason = "No successful build in this run";
    } else {
      try {
        const result = run(stage);
        item.exitCode = result.status;
        if (result.status === 0) item.status = "passed";
        if (result.signal) item.signal = result.signal;
        if (stage === strict) {
          report.coverage = rankCoverage(readSummary());
          if (report.coverage.gaps.length) item.status = "failed";
        }
      } catch {
        item.status = "failed";
        item.reason = "Command or verification evidence unavailable";
      }
    }
    save(report);
    if (item.signal === "SIGINT" || item.signal === "SIGTERM") break;
  }
  report.passed = report.checks.length === stages.length + Number(live) && report.checks.every(c => c.status === "passed");
  report.finishedAt = new Date().toISOString();
  save(report);
  return report;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  if (!process.env.npm_execpath || process.argv.slice(2).some(flag => flag !== "--live")) {
    throw new Error("Use npm run verify:complete or npm run verify:complete -- --live");
  }
  const parent = path.join(root, "coverage");
  mkdirSync(parent, { recursive: true });
  const runDir = mkdtempSync(path.join(parent, "verification-"));
  const coverageDir = path.join(runDir, "strict");
  const output = path.join(runDir, "results.json");
  console.log("Verification report", output);
  const report = verify({
    live: process.argv.includes("--live"),
    run(stage) {
      const args = [process.env.npm_execpath, "run", stage];
      if (stage === strict) args.push("--", "--coverage.reportsDirectory", coverageDir);
      return spawnSync(process.execPath, args, { cwd: root, stdio: "inherit", shell: false });
    },
    readSummary: () => JSON.parse(readFileSync(path.join(coverageDir, "coverage-summary.json"), "utf8")),
    save: data => writeFileSync(output, JSON.stringify(data, null, 2) + "\n"),
  });
  console.table(report.checks);
  console.log("Verification report", output);
  process.exitCode = report.passed ? 0 : 1;
}
