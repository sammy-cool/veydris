#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { AstQualityAnalyzer } from "../lib/sonar/astAnalyzer";
import { scanForHardcodedSecrets } from "../lib/sonar/secretScanner";
import { auditWorkspaceDependencies } from "../lib/scanner/sbomSupplyChainEngine";
import { BRAND } from "../config/brand";
import { CodeIssue, IssueSeverity } from "../lib/sonar/types";
import { APP_META, AUTH_CONSTANTS } from "../constants";

export interface CliOptions {
  command: "sast" | "dast" | "recover-admin" | "help" | "version" | "unknown";
  unknownCommand?: string;
  dir?: string;
  target?: string;
  email?: string;
  password?: string;
  disable2fa?: boolean;
  profile?: "FAST_RECON" | "OWASP_TOP_10" | "FULL_DAST" | "SSL_AUDIT";
  format?: "table" | "json" | "sarif";
  failOn?: IssueSeverity;
  output?: string;
}

const SEVERITY_WEIGHTS: Record<IssueSeverity, number> = {
  INFO: 0,
  MINOR: 1,
  MAJOR: 2,
  CRITICAL: 3,
  BLOCKER: 4,
};

const VALID_CLI_PROFILES: readonly NonNullable<CliOptions["profile"]>[] = [
  "FAST_RECON",
  "OWASP_TOP_10",
  "FULL_DAST",
  "SSL_AUDIT",
];
const VALID_CLI_FORMATS: readonly NonNullable<CliOptions["format"]>[] = [
  "table",
  "json",
  "sarif",
];
const VALID_CLI_SEVERITIES: readonly IssueSeverity[] = [
  "INFO",
  "MINOR",
  "MAJOR",
  "CRITICAL",
  "BLOCKER",
];

function matchEnumOption<T extends string>(value: string, allowed: readonly T[]): T | undefined {
  return allowed.find((item) => item === value);
}

const FLAG_APPLIERS: Record<string, (options: CliOptions, value: string) => void> = {
  "--dir": (o, v) => { o.dir = v; },
  "--target": (o, v) => { o.target = v; },
  "--email": (o, v) => { o.email = v; },
  "--password": (o, v) => { o.password = v; },
  "--output": (o, v) => { o.output = v; },
  "--profile": (o, v) => {
    const parsed = matchEnumOption(v, VALID_CLI_PROFILES);
    if (parsed) o.profile = parsed;
  },
  "--format": (o, v) => {
    const parsed = matchEnumOption(v, VALID_CLI_FORMATS);
    if (parsed) o.format = parsed;
  },
  "--fail-on": (o, v) => {
    const parsed = matchEnumOption(v.toUpperCase(), VALID_CLI_SEVERITIES);
    if (parsed) o.failOn = parsed;
  },
};

function applyCliFlag(options: CliOptions, flag: string, value: string | undefined): boolean {
  if (flag === "--disable-2fa") {
    options.disable2fa = true;
    return false;
  }
  const applier = value ? FLAG_APPLIERS[flag] : undefined;
  if (!applier || !value) return false;
  applier(options, value);
  return true;
}

export function parseCliArgs(args: string[]): CliOptions {
  const options: CliOptions = {
    command: "help",
    format: "table",
    failOn: "BLOCKER",
  };

  if (args.length === 0 || args.includes("--help") || args.includes("-h")) {
    options.command = "help";
    return options;
  }

  if (args.includes("--version") || args.includes("-v")) {
    options.command = "version";
    return options;
  }

  const subCommand = args[0];
  if (subCommand === "sast" || subCommand === "dast" || subCommand === "recover-admin") {
    options.command = subCommand;
  } else if (!subCommand.startsWith("-")) {
    options.command = "unknown";
    options.unknownCommand = subCommand;
  }

  for (let i = 1; i < args.length; i++) {
    if (applyCliFlag(options, args[i], args[i + 1])) {
      i++;
    }
  }

  return options;
}

export function findSourceFiles(dir: string, baseDir = dir): string[] {
  const results: string[] = [];
  if (!fs.existsSync(dir)) return results;

  const entries = fs.readdirSync(dir, { withFileTypes: true });
  for (const entry of entries) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (["node_modules", ".next", ".git", "dist", "build", "coverage"].includes(entry.name)) {
        continue;
      }
      results.push(...findSourceFiles(fullPath, baseDir));
    } else if (entry.isFile()) {
      if (/\.(?:ts|tsx|js|jsx)$/i.test(entry.name) && !entry.name.endsWith(".d.ts")) {
        results.push(fullPath);
      }
    }
  }
  return results;
}

interface SarifDriverRule {
  id: string;
  name: string;
  shortDescription: { text: string };
  help: { text: string };
  properties: {
    tags: string[];
    precision: string;
  };
}

interface SarifResultEntry {
  ruleId: string;
  level: "error" | "warning";
  message: { text: string };
  locations: Array<{
    physicalLocation: {
      artifactLocation: { uri: string };
      region: {
        startLine: number;
        startColumn?: number;
        snippet?: { text: string };
      };
    };
  }>;
}

export interface SarifReport {
  $schema: string;
  version: string;
  runs: Array<{
    tool: {
      driver: {
        name: string;
        version: string;
        informationUri: string;
        rules: SarifDriverRule[];
      };
    };
    results: SarifResultEntry[];
  }>;
}

export function formatSarifOutput(
  sastIssues: CodeIssue[],
  toolName = `${BRAND.name} SAST Engine`
): SarifReport {
  const rulesMap = new Map<string, SarifDriverRule>();
  const results: SarifResultEntry[] = [];

  for (const issue of sastIssues) {
    if (!rulesMap.has(issue.ruleId)) {
      rulesMap.set(issue.ruleId, {
        id: issue.ruleId,
        name: issue.title,
        shortDescription: { text: issue.title },
        help: { text: issue.remediation },
        properties: {
          tags: ["security", issue.cweId || "CWE-General"].filter(Boolean),
          precision: "high",
        },
      });
    }

    results.push({
      ruleId: issue.ruleId,
      level: issue.severity === "BLOCKER" || issue.severity === "CRITICAL" ? "error" : "warning",
      message: { text: issue.message },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: issue.filePath || "source.ts" },
            region: {
              startLine: issue.line,
              startColumn: issue.column,
              snippet: issue.snippet ? { text: issue.snippet } : undefined,
            },
          },
        },
      ],
    });
  }

  return {
    $schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: toolName,
            version: APP_META.version,
            informationUri: BRAND.githubRepoUrl,
            rules: Array.from(rulesMap.values()),
          },
        },
        results,
      },
    ],
  };
}

function mapSbomSeverity(severity: string): IssueSeverity {
  if (severity === "CRITICAL") return "BLOCKER";
  if (severity === "HIGH") return "CRITICAL";
  return "MAJOR";
}

async function collectSbomIssues(scanDir: string): Promise<CodeIssue[]> {
  if (!fs.existsSync(path.join(scanDir, "package.json"))) return [];
  const sbomAudit = await auditWorkspaceDependencies(scanDir, false);
  return sbomAudit.vulnerabilities.map((v) => ({
    id: `SBOM-${v.cveId}`,
    category: "VULNERABILITY",
    severity: mapSbomSeverity(v.severity),
    ruleId: v.cveId,
    title: `[OWASP A06] ${v.title}`,
    message: `${v.description} (${v.packageName}@${v.installedVersion})`,
    line: 1,
    filePath: "package.json",
    snippet: `"${v.packageName}": "${v.installedVersion}"`,
    cweId: v.cweId,
    effortMin: 15,
    remediation: v.upgradeCommand,
  }));
}

async function collectSastAndSecretIssues(scanDir: string): Promise<{ filesCount: number; issues: CodeIssue[] }> {
  const files = findSourceFiles(scanDir);
  const allIssues: CodeIssue[] = [];
  let filesCount = 0;

  for (const file of files) {
    const relPath = path.relative(process.cwd(), file);
    if (relPath.startsWith(`src${path.sep}tests${path.sep}`)) continue;
    const code = fs.readFileSync(file, "utf8");
    filesCount += 1;
    const issues = AstQualityAnalyzer.analyzeAst(code, relPath);
    const isSastDemoPage = relPath.endsWith(path.join("dashboard", "code-analysis", "page.tsx"));
    const secretIssues = isSastDemoPage ? [] : scanForHardcodedSecrets(code, relPath);
    allIssues.push(...issues, ...secretIssues);
  }

  const sbomIssues = await collectSbomIssues(scanDir);
  return { filesCount, issues: [...allIssues, ...sbomIssues] };
}

async function disconnectPrismaSafely(): Promise<void> {
  try {
    const { prisma } = await import("../lib/db/prisma");
    await prisma.$disconnect();
  } catch {
    // No active Prisma client connection to close
  }
}

async function executeRecoverAdminCommand(opts: CliOptions): Promise<{ exitCode: number; output: string }> {
  if (!opts.email || !opts.password || opts.password.length < AUTH_CONSTANTS.MIN_PASSWORD_LENGTH) {
    return {
      exitCode: 1,
      output: `Error: --email <email> and --password <min ${AUTH_CONSTANTS.MIN_PASSWORD_LENGTH} chars> are required for recover-admin.`,
    };
  }

  try {
    const { resetAdminViaCli } = await import("../lib/repositories/userRepository");
    const updated = await resetAdminViaCli({
      email: opts.email,
      newPassword: opts.password,
      disable2fa: Boolean(opts.disable2fa),
    });

    if (!updated) {
      return { exitCode: 1, output: `Error: No user found for email '${opts.email}'.` };
    }

    return {
      exitCode: 0,
      output: `[${BRAND.name} Recovery] Password reset and all prior sessions revoked for ${updated.email} (${updated.role}). 2FA active: ${updated.totpEnabled}.`,
    };
  } finally {
    await disconnectPrismaSafely();
  }
}

function formatSastTableOutput(scanDir: string, filesCount: number, allIssues: CodeIssue[], failOn: IssueSeverity, failingCount: number): string {
  const summaryLines = [
    `\n[${BRAND.name} SAST] Audited ${filesCount} source files across ${scanDir}`,
    `[${BRAND.name} SAST] Total Findings: ${allIssues.length} (Failing threshold [${failOn}]: ${failingCount})`,
    "--------------------------------------------------------------------------------",
  ];
  for (const issue of allIssues.slice(0, 30)) {
    summaryLines.push(`[${issue.severity}] [${issue.ruleId}] Line ${issue.line}: ${issue.title}`);
    summaryLines.push(`  Message: ${issue.message}`);
    summaryLines.push(`  Fix: ${issue.remediation}\n`);
  }
  if (allIssues.length > 30) {
    summaryLines.push(`... and ${allIssues.length - 30} additional findings.`);
  }
  return summaryLines.join("\n");
}

async function executeSastCommand(opts: CliOptions): Promise<{ exitCode: number; output: string }> {
  const scanDir = path.resolve(opts.dir || process.cwd());
  if (!fs.statSync(scanDir, { throwIfNoEntry: false })?.isDirectory()) {
    return { exitCode: 1, output: `Error: SAST directory does not exist or is not a directory: ${scanDir}` };
  }
  const { filesCount, issues: allIssues } = await collectSastAndSecretIssues(scanDir);

  const failOnSeverity = opts.failOn || "BLOCKER";
  const minWeight = SEVERITY_WEIGHTS[failOnSeverity] ?? 4;
  const failingIssues = allIssues.filter((i) => (SEVERITY_WEIGHTS[i.severity] ?? 0) >= minWeight);
  const exitCode = failingIssues.length > 0 ? 1 : 0;

  let output = "";
  if (opts.format === "json") {
    output = JSON.stringify({ totalFiles: filesCount, totalIssues: allIssues.length, issues: allIssues }, null, 2);
  } else if (opts.format === "sarif") {
    output = JSON.stringify(formatSarifOutput(allIssues), null, 2);
  } else {
    output = formatSastTableOutput(scanDir, filesCount, allIssues, failOnSeverity, failingIssues.length);
  }

  if (opts.output) {
    fs.writeFileSync(opts.output, output, "utf8");
  }
  return { exitCode, output };
}

async function executeDastCommand(opts: CliOptions): Promise<{ exitCode: number; output: string }> {
  if (!opts.target) {
    return { exitCode: 1, output: "Error: --target <url> is required for DAST scanning." };
  }

  try {
    const { scanOrchestrator } = await import("../lib/scanner/orchestrator");
    const result = await scanOrchestrator.runScan(opts.target, opts.profile || "OWASP_TOP_10", false);
    const criticalOrHigh = result.findings.filter((f) => f.severity === "CRITICAL" || f.severity === "HIGH");
    const exitCode = criticalOrHigh.length > 0 ? 1 : 0;

    const output =
      opts.format === "json"
        ? JSON.stringify(result, null, 2)
        : `\n[${BRAND.name} DAST] Target: ${opts.target} | Findings: ${result.findings.length} | Duration: ${result.totalDurationMs}ms\n` +
          result.findings.map((f) => ` - [${f.severity}] ${f.title} (${f.affectedUrl})`).join("\n");

    if (opts.output) {
      fs.writeFileSync(opts.output, output, "utf8");
    }
    return { exitCode, output };
  } finally {
    await disconnectPrismaSafely();
  }
}

export async function runCli(argv = process.argv.slice(2)): Promise<{ exitCode: number; output: string }> {
  const opts = parseCliArgs(argv);

  if (opts.command === "version") {
    return { exitCode: 0, output: `${BRAND.name} CLI v${APP_META.version}` };
  }

  if (opts.command === "unknown") {
    return {
      exitCode: 1,
      output: `Error: Unknown command '${opts.unknownCommand}'. Run '${BRAND.name.toLowerCase()} --help' for usage.`,
    };
  }

  if (opts.command === "help") {
    const helpText = `
${BRAND.name} Headless Security CLI (CI/CD Scanner)

USAGE:
  ${BRAND.name.toLowerCase()} <command> [options]

COMMANDS:
  sast               Execute AST-based Static Application Security Testing on codebase
  dast               Execute Dynamic Application Security Testing against live HTTP target
  recover-admin      Break-glass sole-owner recovery: reset password/2FA & revoke sessions

OPTIONS:
  --dir <path>       Directory to audit for SAST (default: current working directory)
  --target <url>     Target URL for DAST scan (e.g. ${BRAND.productionUrl})
  --email <email>    Admin account email for recover-admin
  --password <pw>    New password (min ${AUTH_CONSTANTS.MIN_PASSWORD_LENGTH} chars) for recover-admin
  --disable-2fa      Clear lost TOTP/recovery codes during recover-admin
  --profile <mode>   DAST Profile: FAST_RECON | OWASP_TOP_10 | FULL_DAST | SSL_AUDIT (default: OWASP_TOP_10)
  --format <fmt>     Output format: table | json | sarif (default: table)
  --fail-on <sev>    Exit with code 1 if findings reach: BLOCKER | CRITICAL | MAJOR (default: BLOCKER)
  --output <file>    Optional path to write report output
  --help, -h         Show this help manual
  --version, -v      Show ${BRAND.name} CLI version
`;
    return { exitCode: 0, output: helpText.trim() };
  }

  if (opts.command === "recover-admin") return executeRecoverAdminCommand(opts);
  if (opts.command === "sast") return executeSastCommand(opts);
  if (opts.command === "dast") return executeDastCommand(opts);
  return { exitCode: 1, output: "Error: Invalid CLI command." };
}

// Direct invocation handler
if (process.argv[1] && (process.argv[1].endsWith("index.ts") || process.argv[1].endsWith("veydris.mjs"))) {
  runCli().then(({ exitCode, output }) => {
    if (output) console.log(output);
    process.exit(exitCode);
  });
}
