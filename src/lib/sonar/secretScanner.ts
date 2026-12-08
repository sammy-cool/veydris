import { CodeIssue } from "./types";

interface SecretRule {
  ruleId: string;
  title: string;
  severity: "BLOCKER" | "CRITICAL";
  pattern: RegExp;
  message: string;
  remediation: string;
}

const SECRET_RULES: SecretRule[] = [
  {
    ruleId: "SEC-AWS-001",
    title: "Hardcoded AWS Access Key ID (CWE-798)",
    severity: "BLOCKER",
    pattern: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/,
    message: "Exposed AWS IAM Access Key ID detected in source code.",
    remediation: "Revoke key in AWS IAM immediately and load credentials via AWS_ACCESS_KEY_ID env var or IAM Roles.",
  },
  {
    ruleId: "SEC-GH-001",
    title: "Hardcoded GitHub Personal Access Token (CWE-798)",
    severity: "BLOCKER",
    pattern: /\b(ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,80}\b|\bgithub_pat_\w{20,100}\b/,
    message: "Exposed GitHub token detected in source code.",
    remediation: "Revoke the token in GitHub Developer Settings and inject via process.env.GITHUB_TOKEN.",
  },
  {
    ruleId: "SEC-PEM-001",
    title: "Embedded Private Cryptographic Key (CWE-798)",
    severity: "BLOCKER",
    pattern: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/,
    message: "Private cryptographic key block embedded directly in source code.",
    remediation: "Remove the private key from source control, rotate certificates, and mount via a secrets manager.",
  },
  {
    ruleId: "SEC-STRIPE-001",
    title: "Hardcoded Stripe Live API Key (CWE-798)",
    severity: "BLOCKER",
    pattern: /\b(sk_live|rk_live)_[A-Za-z0-9]{16,80}\b/,
    message: "Live Stripe secret API key detected in source code.",
    remediation: "Roll the Stripe key in the Stripe Dashboard and store it in process.env.STRIPE_SECRET_KEY.",
  },
  {
    ruleId: "SEC-SLACK-001",
    title: "Hardcoded Slack Token (CWE-798)",
    severity: "BLOCKER",
    pattern: /\bxox[bp]-\d{8,20}-[0-9A-Za-z-]{10,64}\b/,
    message: "Hardcoded Slack bot/user OAuth token detected.",
    remediation: "Revoke the Slack token and move it to environment secrets.",
  },
  {
    ruleId: "SEC-DB-001",
    title: "Database Connection URI with Embedded Credentials (CWE-798)",
    severity: "BLOCKER",
    pattern: /\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s"']{1,40}:[^@\s"']{4,64}@[^\s"']{3,100}/i,
    message: "Database connection string contains hardcoded username and password.",
    remediation: "Use process.env.DATABASE_URL and rotate the database password.",
  },
];

const GENERIC_ASSIGNMENT_RE =
  /\b(\w*(?:secret|api[_-]?key|jwt[_-]?secret|auth[_-]?token|private[_-]?key|client[_-]?secret)\w*)\b\s*[:=]\s*["']([^"'\r\n]{12,128})["']/i;

const PLACEHOLDER_RE = /(?:example|placeholder|your[_-]|changeme|dummy|sample|test[_-]?key|xxxx|\*\*\*|<[^>]+>)/i;

export function calculateShannonEntropy(input: string): number {
  if (!input) return 0;
  const counts = new Map<string, number>();
  for (const ch of input) {
    counts.set(ch, (counts.get(ch) || 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / input.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function redactSecret(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.length <= 8) return "****";
  return `${trimmed.slice(0, 4)}****${trimmed.slice(-4)}`;
}

function isInputPlaceholderOnly(lineText: string): boolean {
  return (
    /\bplaceholder\s*=\s*["']/.test(lineText) &&
    !/(?:AKIA[0-9a-z]{16}|ghp_[a-z0-9]{20,}|sk_(?:live|test)_[a-z0-9]{16,}|BEGIN (?:RSA|EC|OPENSSH) PRIVATE KEY)/i.test(
      lineText
    )
  );
}

function matchExplicitSecretRulesForLine(
  lineText: string,
  lineNum: number,
  fileName: string
): CodeIssue[] {
  const matched: CodeIssue[] = [];
  for (const rule of SECRET_RULES) {
    const match = rule.pattern.exec(lineText);
    if (!match || /x{8,}/i.test(match[0])) continue;
    matched.push({
      id: `SECRET-${rule.ruleId}-L${lineNum}`,
      ruleId: rule.ruleId,
      category: "VULNERABILITY",
      severity: rule.severity,
      title: rule.title,
      message: `${rule.message} (Detected: ${redactSecret(match[0])})`,
      line: lineNum,
      filePath: fileName,
      snippet: lineText.trim().replaceAll(match[0], redactSecret(match[0])).slice(0, 120),
      remediation: rule.remediation,
      effortMin: 15,
      cweId: "CWE-798",
    });
  }
  return matched;
}

function matchHighEntropyLiteral(
  lineText: string,
  lineNum: number,
  fileName: string
): CodeIssue | null {
  if (lineText.includes("process.env")) return null;
  const genMatch = GENERIC_ASSIGNMENT_RE.exec(lineText);
  if (!genMatch) return null;

  const [, varName, candidateValue] = genMatch;
  if (PLACEHOLDER_RE.test(candidateValue)) return null;

  const entropy = calculateShannonEntropy(candidateValue);
  if (entropy < 3.2) return null;

  return {
    id: `SECRET-ENTROPY-L${lineNum}`,
    ruleId: "SEC-ENTROPY-001",
    category: "VULNERABILITY",
    severity: "CRITICAL",
    title: `Hardcoded High-Entropy Secret in '${varName}' (CWE-798)`,
    message: `High-entropy credential literal (${entropy.toFixed(2)} bits/char) assigned to '${varName}' (${redactSecret(candidateValue)}).`,
    line: lineNum,
    filePath: fileName,
    snippet: lineText.trim().replaceAll(candidateValue, redactSecret(candidateValue)).slice(0, 120),
    remediation: `Move '${varName}' to environment variables (process.env.${varName.toUpperCase()}) and rotate the secret.`,
    effortMin: 15,
    cweId: "CWE-798",
  };
}

/**
 * Scans source code lines for hardcoded API keys, private keys, DB credentials, and high-entropy secrets.
 */
export function scanForHardcodedSecrets(sourceCode: string, fileName = "source.ts"): CodeIssue[] {
  const issues: CodeIssue[] = [];
  const lines = sourceCode.split("\n");

  for (let idx = 0; idx < lines.length; idx++) {
    const lineText = lines[idx] || "";
    const lineNum = idx + 1;
    if (isInputPlaceholderOnly(lineText)) continue;

    const explicitIssues = matchExplicitSecretRulesForLine(lineText, lineNum, fileName);
    if (explicitIssues.length > 0) {
      issues.push(...explicitIssues);
      continue;
    }

    const entropyIssue = matchHighEntropyLiteral(lineText, lineNum, fileName);
    if (entropyIssue) {
      issues.push(entropyIssue);
    }
  }

  return issues;
}
