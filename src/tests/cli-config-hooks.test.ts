import { describe, it, expect, afterEach } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { runCli } from "@/cli/index";
import { DASHBOARD_NAV_ITEMS } from "@/config/navigation";
import { formatDuration, copyTextToClipboard } from "@/lib/utils";
import { computeHotspotsRating, computeMaintainabilityRating, computeReliabilityRating, computeSecurityRating } from "@/lib/sonar/types";

afterEach(() => {
  process.exitCode = undefined;
});

describe("CLI Arguments, Navigation Registry, Ratings & Shared Utils", () => {
  it("returns exit code 1 on unknown CLI command and missing scan --target", async () => {
    const unknownRes = await runCli(["unknown-subcommand"]);
    expect(unknownRes.exitCode).toBe(1);

    const dastNoTarget = await runCli(["dast"]);
    expect(dastNoTarget.exitCode).toBe(1);
  });

  it("executes CLI SAST audit and writes SARIF artifact with --fail-on threshold check", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "veydris-cli-"));
    const srcFile = path.join(tmpDir, "vuln.ts");
    const sarifOut = path.join(tmpDir, "report.sarif");
    fs.writeFileSync(srcFile, 'export function run(x: string) { return eval(x); }\n', "utf8");

    try {
      const cliRes = await runCli(["sast", "--dir", tmpDir, "--format", "sarif", "--output", sarifOut, "--fail-on", "INFO"]);
      expect(fs.existsSync(sarifOut)).toBe(true);
      const parsed = JSON.parse(fs.readFileSync(sarifOut, "utf8"));
      expect(parsed.version).toBe("2.1.0");
      expect(cliRes.exitCode).toBe(1);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("exposes valid centralized DASHBOARD_NAV_ITEMS routes without duplicates", () => {
    expect(DASHBOARD_NAV_ITEMS.length).toBeGreaterThanOrEqual(10);
    const hrefs = DASHBOARD_NAV_ITEMS.map((item) => item.href);
    expect(new Set(hrefs).size).toBe(hrefs.length);
    for (const item of DASHBOARD_NAV_ITEMS) {
      expect(item.href.startsWith("/dashboard")).toBe(true);
      expect(item.name.trim().length).toBeGreaterThan(0);
    }
  });

  it("computes accurate Sonar ratings across A..E thresholds and formats durations", () => {
    expect(computeSecurityRating(0, 0, 0)).toBe("A");
    expect(computeSecurityRating(1, 0, 0)).toBe("C");
    expect(computeSecurityRating(1, 0, 1)).toBe("D");
    expect(computeSecurityRating(1, 1, 0)).toBe("E");

    expect(computeReliabilityRating(0)).toBe("A");
    expect(computeReliabilityRating(2)).toBe("C");
    expect(computeReliabilityRating(6)).toBe("E");

    expect(computeMaintainabilityRating(3)).toBe("A");
    expect(computeMaintainabilityRating(15)).toBe("C");
    expect(computeMaintainabilityRating(60)).toBe("E");

    expect(computeHotspotsRating(0)).toBe("A");
    expect(computeHotspotsRating(1)).toBe("C");
    expect(computeHotspotsRating(4)).toBe("D");

    expect(formatDuration(45)).toBe("45s");
    expect(formatDuration(125)).toBe("2m 5s");
  });

  it("returns false cleanly when clipboard API is unavailable in Node", async () => {
    const copied = await copyTextToClipboard("hello");
    expect(copied).toBe(false);
  });
});
