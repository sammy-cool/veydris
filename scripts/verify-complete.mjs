import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
const strict = "test:coverage:release";
const stages = ["doctor", "audit:dependencies", "test:smoke", "test:recovery", strict,
  "format:check", "typecheck", "lint", "scan:self", "build:verification", "test:e2e", "regression:container"];
const metrics = ["lines", "branches", "functions", "statements"];
const summaryPath = "strict/coverage-summary.json";

function missing(row, name) {
  return Object.fromEntries(metrics.map(key => {
    const { total, covered, pct } = row?.[key] ?? {};
    if (!Number.isSafeInteger(total) || !Number.isSafeInteger(covered) || covered < 0 || covered > total) {
      throw new Error(`Invalid ${key} counts in ${name}`);
    }
    // Istanbul truncates percentages to two decimal places.
    const expected = total ? Math.floor((100000 * covered / total) / 10) / 100 : 100;
    if (pct !== undefined && pct !== expected && !(total === 0 && pct === 0)) throw new Error(`Invalid ${key} percentage in ${name}`);
    return [key, total - covered];
  }));
}

export function rankCoverage(summary, base = root) {
  const { total, ...files } = summary;
  const remaining = missing(total, "total");
  const entries = Object.entries(files);
  if (!entries.length || !metrics.some(key => total[key].total > 0)) throw new Error("Empty coverage report");
  const gaps = entries.map(([file, row]) => ({
    file: path.relative(base, path.resolve(base, file)).split(path.sep).join("/"), ...missing(row, file),
  }));
  for (const key of metrics) {
    for (const field of ["total", "covered"]) {
      const sum = entries.reduce((count, [, row]) => count + row[key][field], 0);
      if (sum !== total[key][field]) throw new Error(`Coverage totals disagree for ${key}.${field}`);
    }
  }
  return { total, remaining, files: gaps.length,
    gaps: gaps.filter(row => metrics.some(key => row[key] > 0))
      .sort((a, b) => b.lines - a.lines || b.branches - a.branches || a.file.localeCompare(b.file)) };
}

function runCheck(item, run) {
  try {
    const { status, signal, error } = run(item.stage);
    item.exitCode = status;
    if (signal) item.signal = signal;
    if (error) throw error;
    if (signal) return `Terminated by ${signal}`;
    if (status !== 0) return status == null ? "No exit code" : `Command exited with code ${status}`;
  } catch (error) {
    return `Command failed: ${error.message}`;
  }
}

function collectCoverage(report, readSummary) {
  try {
    report.coverage = rankCoverage(readSummary());
    if (report.coverage.gaps.length) return "Coverage below 100%";
  } catch (error) {
    if (error.code === "ENOENT") return `Missing ${summaryPath}`;
    if (error instanceof SyntaxError) return `Invalid JSON in ${summaryPath}`;
    return `Cannot verify ${summaryPath}: ${error.message}`;
  }
}

export function verify({ run, readSummary, save, live = false }) {
  const checks = [...stages, ...(live ? ["smoke:live"] : [])].map(stage => ({ stage, status: "pending" }));
  const report = { startedAt: new Date().toISOString(), passed: false, checks };
  let interruption;
  for (const item of checks) {
    const build = checks.find(check => check.stage === "build:verification");
    if (interruption || (item.stage === "test:e2e" && build.status !== "passed")) {
      item.status = "blocked";
      item.reason = interruption ?? "No successful build in this run";
    } else {
      item.status = "running";
      save(report);
      const reason = runCheck(item, run);
      const evidenceIssue = item.stage === strict ? collectCoverage(report, readSummary) : undefined;
      item.status = reason || evidenceIssue ? "failed" : "passed";
      if (item.status === "failed") item.reason = [reason, evidenceIssue].filter(Boolean).join(". ");
      if (["SIGINT", "SIGTERM"].includes(item.signal)) interruption = `Interrupted during ${item.stage} (${item.signal})`;
    }
    save(report);
  }
  report.passed = checks.every(check => check.status === "passed");
  report.finishedAt = new Date().toISOString();
  save(report);
  return report;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  if (!process.env.npm_execpath || process.argv.slice(2).some(flag => flag !== "--live")) {
    throw new Error("Use npm run verify:complete or npm run verify:complete -- --live");
  }
  // A separate coverage invocation can clean Vitest's default output directory.
  const parent = path.join(root, ".verification");
  mkdirSync(parent, { recursive: true });
  const runDir = mkdtempSync(path.join(parent, "verification-"));
  const output = path.join(runDir, "results.json");
  console.log("Verification report", output);
  const report = verify({
    live: process.argv.includes("--live"),
    run(stage) {
      const args = [process.env.npm_execpath, "run", stage];
      if (stage === strict) args.push("--", "--coverage.reportsDirectory", path.dirname(path.join(runDir, summaryPath)));
      return spawnSync(process.execPath, args, { cwd: root, stdio: "inherit", shell: false });
    },
    readSummary: () => JSON.parse(readFileSync(path.join(runDir, summaryPath), "utf8")),
    save(data) {
      writeFileSync(output + ".tmp", JSON.stringify(data, null, 2) + "\n");
      renameSync(output + ".tmp", output);
    },
  });
  console.table(report.checks);
  if (report.coverage) {
    console.log(`Uncovered counts across ${report.coverage.files} measured files`, report.coverage.remaining);
  }
  console.log("Verification report", output);
  process.exitCode = report.passed ? 0 : 1;
}
