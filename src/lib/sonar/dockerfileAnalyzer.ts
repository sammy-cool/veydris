import { CodeIssue } from "./types";

const ENV_SECRET_RE =
  /^\s*(?:ENV|ARG)\s+[A-Z0-9_]*(?:SECRET|PASSWORD|PASS|TOKEN|API_KEY|PRIVATE_KEY)[A-Z0-9_]*\s*=\s*["']?[^\s"']{4,}/i;

const REMOTE_ADD_RE = /^\s*ADD\s+https?:\/\//i;
const PIPE_SHELL_RE = /(?:curl|wget)\s+[^\n|]{4,180}\|\s*(?:sh|bash|zsh)\b/i;

function checkFromInstruction(
  trimmed: string,
  lineNum: number,
  fileName: string,
  definedStages: Set<string>
): { matched: boolean; issue: CodeIssue | null } {
  const fromStageMatch = /^FROM\s+(?:--platform=\S+\s+)?([^\s]+)(?:\s+AS\s+([^\s]+))?/i.exec(trimmed);
  if (!fromStageMatch) return { matched: false, issue: null };

  const baseRef = fromStageMatch[1].toLowerCase();
  const stageAlias = fromStageMatch[2]?.toLowerCase();
  if (stageAlias) definedStages.add(stageAlias);

  const isInternalOrScratch = baseRef === "scratch" || definedStages.has(baseRef);
  const isUnpinned = !baseRef.includes(":") || baseRef.endsWith(":latest");
  if (isInternalOrScratch || !isUnpinned) return { matched: true, issue: null };

  return {
    matched: true,
    issue: {
      id: `DOCKER-FROM-L${lineNum}`,
      ruleId: "DOC-002",
      category: "VULNERABILITY",
      severity: "MAJOR",
      title: "Unpinned Base Image Tag (:latest) in Dockerfile (CWE-1104)",
      message: "Base image uses ':latest' or omits a pinned version/digest, causing non-deterministic supply chain builds.",
      line: lineNum,
      filePath: fileName,
      snippet: trimmed.slice(0, 120),
      remediation: "Pin an immutable version tag or SHA256 digest (e.g., FROM node:20.18-alpine@sha256:...).",
      effortMin: 10,
      cweId: "CWE-1104",
    },
  };
}

function checkDirectiveIssues(trimmed: string, lineNum: number, fileName: string): CodeIssue[] {
  const found: CodeIssue[] = [];
  if (ENV_SECRET_RE.test(trimmed)) {
    found.push({
      id: `DOCKER-ENV-L${lineNum}`,
      ruleId: "DOC-003",
      category: "VULNERABILITY",
      severity: "BLOCKER",
      title: "Hardcoded Secret in Container ENV/ARG (CWE-798)",
      message: "Sensitive credential baked into image layer via ENV/ARG can be extracted with 'docker history'.",
      line: lineNum,
      filePath: fileName,
      snippet: trimmed.split("=")[0] + "=****",
      remediation: "Pass secrets at runtime via '--env-file' or secret mounts (--mount=type=secret).",
      effortMin: 15,
      cweId: "CWE-798",
    });
  }
  if (REMOTE_ADD_RE.test(trimmed)) {
    found.push({
      id: `DOCKER-ADD-L${lineNum}`,
      ruleId: "DOC-004",
      category: "SECURITY_HOTSPOT",
      severity: "MAJOR",
      title: "Remote URL Fetch via ADD Instruction (CWE-494)",
      message: "Using ADD with remote HTTP(S) URLs skips integrity verification and risks MITM tampering.",
      line: lineNum,
      filePath: fileName,
      snippet: trimmed.slice(0, 120),
      remediation: "Use COPY for local files or curl/wget with explicit SHA256 checksum verification.",
      effortMin: 10,
      cweId: "CWE-494",
    });
  }
  if (PIPE_SHELL_RE.test(trimmed)) {
    found.push({
      id: `DOCKER-PIPE-L${lineNum}`,
      ruleId: "DOC-005",
      category: "VULNERABILITY",
      severity: "CRITICAL",
      title: "Unverified Remote Script Piped to Shell (CWE-829)",
      message: "Piping curl/wget output directly into sh/bash executes unverified remote code during image build.",
      line: lineNum,
      filePath: fileName,
      snippet: trimmed.slice(0, 120),
      remediation: "Download the installer, verify its PGP/SHA256 signature, and then execute.",
      effortMin: 15,
      cweId: "CWE-829",
    });
  }
  return found;
}

/**
 * Analyzes Dockerfiles / Containerfiles against CIS Docker Benchmark & CWE controls.
 */
export function analyzeDockerfileSecurity(sourceCode: string, fileName = "Dockerfile"): CodeIssue[] {
  const issues: CodeIssue[] = [];
  const lines = sourceCode.split(/\r?\n/);

  let hasNonRootUser = false;
  let hasHealthcheck = false;
  let lastUserLine = 1;
  const definedStages = new Set<string>();

  for (let idx = 0; idx < lines.length; idx++) {
    const trimmed = (lines[idx] || "").trim();
    const lineNum = idx + 1;
    if (!trimmed || trimmed.startsWith("#")) continue;

    const fromResult = checkFromInstruction(trimmed, lineNum, fileName, definedStages);
    if (fromResult.matched) {
      // Each FROM stage starts as root unless explicitly switched via USER in that final stage
      hasNonRootUser = false;
      if (fromResult.issue) issues.push(fromResult.issue);
    }

    issues.push(...checkDirectiveIssues(trimmed, lineNum, fileName));

    if (/^USER\s+(?:root|0(?::0)?)(?:\s|$)/i.test(trimmed)) {
      hasNonRootUser = false;
      lastUserLine = lineNum;
    } else if (/^USER\s+\S+/i.test(trimmed)) {
      hasNonRootUser = true;
    }

    if (/^HEALTHCHECK\s+/i.test(trimmed)) {
      hasHealthcheck = true;
    }
  }

  if (!hasNonRootUser) {
    issues.push({
      id: "DOCKER-ROOT-USER",
      ruleId: "DOC-001",
      category: "VULNERABILITY",
      severity: "CRITICAL",
      title: "Container Runs as Privileged Root User (CIS 4.1 / CWE-250)",
      message: "Dockerfile does not drop privileges to a non-root USER, increasing container breakout blast radius.",
      line: lastUserLine,
      filePath: fileName,
      snippet: "Missing non-root USER instruction",
      remediation: "Create a dedicated least-privilege user and add 'USER appuser' before ENTRYPOINT/CMD.",
      effortMin: 10,
      cweId: "CWE-250",
    });
  }

  if (!hasHealthcheck) {
    issues.push({
      id: "DOCKER-HEALTHCHECK",
      ruleId: "DOC-006",
      category: "CODE_SMELL",
      severity: "MINOR",
      title: "Missing Container HEALTHCHECK Instruction (CIS 4.6)",
      message: "Container lacks a HEALTHCHECK probe for orchestrator liveness monitoring.",
      line: 1,
      filePath: fileName,
      snippet: "Missing HEALTHCHECK directive",
      remediation: "Add 'HEALTHCHECK --interval=30s --timeout=5s CMD curl -f http://localhost:3000/api/health || exit 1'.",
      effortMin: 5,
      cweId: "CWE-693",
    });
  }

  return issues;
}
