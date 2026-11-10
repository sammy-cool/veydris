import {
  CodeIssue,
  CodeQualityReport,
  IssueCategory,
  IssueSeverity,
  QualityGateCondition,
  QualityGateStatus,
  SonarRating,
} from "./types";
import { AstQualityAnalyzer } from "./astAnalyzer";

interface RuleDefinition {
  id: string;
  category: IssueCategory;
  severity: IssueSeverity;
  title: string;
  pattern: RegExp;
  cweId?: string;
  effortMin: number;
  message: (match: RegExpExecArray, lineNum: number) => string;
  remediation: string;
  languages?: string[];
}

const SAST_RULES: RuleDefinition[] = [
  // ─── 1. VULNERABILITIES (Security) ─────────────────────────────────
  {
    id: "S3649",
    category: "VULNERABILITY",
    severity: "BLOCKER",
    title: "SQL Injection: Dynamic Query Concatenation",
    cweId: "CWE-89",
    effortMin: 45,
    pattern: /(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\s+.*(?:[`"']\s*\+\s*\w+|\+\s*[`"']|\$\{[^}]+\}|%\s*\w+|\.format\()/i,
    message: (_, line) => `Line ${line}: Unsanitized user variable detected inside raw SQL string. This enables SQL Injection.`,
    remediation: "Use parameterized queries or prepared statements (e.g., ORM query binding, `db.query('SELECT $1', [id])`).",
  },
  {
    id: "S5144",
    category: "VULNERABILITY",
    severity: "BLOCKER",
    title: "Server-Side Request Forgery (SSRF)",
    cweId: "CWE-918",
    effortMin: 40,
    pattern: /(?:fetch|axios(?:\.get|\.post|\.request)?|http\.get|request)\s*\(\s*(?:req\.(?:query|body|params|url)|\w*(?:targetUrl|destUrl|userUrl|requestUrl|remoteUrl|url))\b/i,
    message: (_, line) => `Line ${line}: Dynamic request destination taken directly from untrusted input without IP/domain validation.`,
    remediation: "Validate destination URLs against an allowlist and block private/loopback IP ranges (RFC1918/RFC4193).",
  },
  {
    id: "S5247",
    category: "VULNERABILITY",
    severity: "BLOCKER",
    title: "Cross-Site Scripting (XSS): Direct DOM Injection",
    cweId: "CWE-79",
    effortMin: 30,
    pattern: /(?:innerHTML|outerHTML|document\.write|dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:)/,
    message: (_, line) => `Line ${line}: Unsanitized HTML assignment detected. Allows execution of malicious client-side scripts.`,
    remediation: "Use safe text assignment (`textContent`, `innerText`) or sanitize with DOMPurify before rendering HTML.",
  },
  {
    id: "S2083",
    category: "VULNERABILITY",
    severity: "CRITICAL",
    title: "Path Traversal: Unvalidated File Path Construction",
    cweId: "CWE-22",
    effortMin: 35,
    pattern: /(?:readFile|writeFile|createReadStream|createWriteStream|unlink|stat)\s*\(\s*(?:path\.join\s*\([^)]*req\.(?:params|query|body)|\w*\s*\+\s*req\.)/i,
    message: (_, line) => `Line ${line}: File system operation constructed using untrusted user input without path normalization check.`,
    remediation: "Sanitize filenames using `path.basename()` and verify that the canonical path starts with the allowed root directory.",
  },
  {
    id: "S4721",
    category: "VULNERABILITY",
    severity: "BLOCKER",
    title: "Command Injection: Dynamic Subprocess Execution",
    cweId: "CWE-78",
    effortMin: 50,
    pattern: /(?:exec|execSync|spawn|popen|system)\s*\(\s*(?:[`"'].*?\$\{[^}]+\}|[`"'].*?["']\s*\+|req\.(?:query|body|params)|\w*\s*\+)/i,
    message: (_, line) => `Line ${line}: Executing system shell commands with concatenated arguments allows arbitrary command injection.`,
    remediation: "Use `execFile` or `spawn` with an array of fixed arguments and `shell: false`. Avoid passing commands to a shell interpreter.",
  },
  {
    id: "S1523",
    category: "VULNERABILITY",
    severity: "BLOCKER",
    title: "Arbitrary Code Execution: Dynamic Evaluation",
    cweId: "CWE-95",
    effortMin: 45,
    pattern: /\b(?:eval|Function)\s*\([^)]+\)/,
    message: (_, line) => `Line ${line}: Use of dynamic evaluation ('eval' or 'new Function') can lead to arbitrary code execution.`,
    remediation: "Refactor to use structured data parsing (e.g. `JSON.parse()`) or safe lookup tables instead of dynamic evaluation.",
  },
  {
    id: "S5135",
    category: "VULNERABILITY",
    severity: "BLOCKER",
    title: "Insecure Deserialization: Unsafe Object Loading",
    cweId: "CWE-502",
    effortMin: 50,
    pattern: /(?:yaml\.(?:load|unsafe_load)\s*\([^)]*(?!SafeLoader)|pickle\.(?:loads?|Unpickler)|unserialize\s*\(|deserialize\s*\()/i,
    message: (_, line) => `Line ${line}: Untrusted object deserialization detected. Allows arbitrary code execution and object injection.`,
    remediation: "Use safe deserialization parsers (e.g., `yaml.safe_load()`, `JSON.parse()`). Never unpickle or unserialize untrusted user payloads.",
  },
  {
    id: "S2755",
    category: "VULNERABILITY",
    severity: "CRITICAL",
    title: "XML External Entity (XXE) Injection",
    cweId: "CWE-611",
    effortMin: 40,
    pattern: /(?:parseXml\s*\([^)]*noent\s*:\s*true|xml2js\.(?:Parser|parseString)\s*\([^)]*explicitEntities\s*:\s*true|lxml\.etree\.(?:fromstring|XML|parse)\s*\([^)]*resolve_entities\s*=\s*True)/i,
    message: (_, line) => `Line ${line}: XML parser configured with external entity resolution enabled. Vulnerable to SSRF and local file disclosure.`,
    remediation: "Disable DTD and external entity resolution in XML parsers (`disallow-doctype-decl: true`, `resolve_entities: false`).",
  },
  {
    id: "S5146",
    category: "VULNERABILITY",
    severity: "MAJOR",
    title: "Open Redirect: Untrusted Target Location",
    cweId: "CWE-601",
    effortMin: 25,
    pattern: /(?:res\.redirect\s*\(\s*(?:req\.(?:query|body|params)|\w*(?:target|dest|next|returnUrl|redirectUrl))\b|window\.location(?:\.href)?\s*=\s*(?:req\.|params\.get))/i,
    message: (_, line) => `Line ${line}: HTTP redirection using unvalidated destination parameter enables phishing and credential harvesting.`,
    remediation: "Validate destination URLs against a strict whitelist of relative paths or trusted domains before issuing 30x redirects.",
  },
  {
    id: "S5659",
    category: "VULNERABILITY",
    severity: "BLOCKER",
    title: "JWT Insecure Algorithm: 'none' Allowed",
    cweId: "CWE-327",
    effortMin: 35,
    pattern: /(?:jwt\.verify\s*\([^)]*algorithms?\s*:\s*\[[^\]]*["']none["']|algorithms\s*:\s*\[[^\]]*["']none["'])/i,
    message: (_, line) => `Line ${line}: JWT verification allows 'none' algorithm, permitting token signature bypass.`,
    remediation: "Explicitly enforce cryptographic algorithms (e.g. `algorithms: ['RS256']` or `['HS256']`) and reject unsigned tokens.",
  },
  {
    id: "S4507",
    category: "SECURITY_HOTSPOT",
    severity: "MAJOR",
    title: "Information Disclosure: Stack Trace in Response",
    cweId: "CWE-209",
    effortMin: 15,
    pattern: /(?:res\.(?:status\(\d+\)\.)?json\s*\(\s*\{[^}]*(?:err\.stack|error\.stack)\b|res\.send\s*\(\s*(?:err\.stack|error\.stack))/i,
    message: (_, line) => `Line ${line}: Runtime exception stack trace leaked directly to client response. Discloses internal framework and database architecture.`,
    remediation: "Log stack traces internally to secure monitoring systems. Return standardized generic error messages to clients.",
  },

  // ─── 2. SECURITY HOTSPOTS ──────────────────────────────────────────
  {
    id: "S2068",
    category: "SECURITY_HOTSPOT",
    severity: "CRITICAL",
    title: "Hardcoded Credential or API Secret",
    cweId: "CWE-798",
    effortMin: 20,
    pattern: /(?:(?:password|passwd|secret|api[_-]?key|access[_-]?token|private[_-]?key)\s*[:=]\s*["'][A-Za-z0-9_\-./+=]{8,}["']|AKIA[0-9A-Z]{16}|ghp_[0-9a-zA-Z]{36}|-----BEGIN (?:RSA )?PRIVATE KEY-----)/i,
    message: (_, line) => `Line ${line}: Hardcoded secret or credential token detected. Secrets must never be stored in plain text.`,
    remediation: "Store credentials in environment variables or an enterprise secret manager (e.g. HashiCorp Vault, AWS Secrets Manager).",
  },
  {
    id: "S4790",
    category: "SECURITY_HOTSPOT",
    severity: "CRITICAL",
    title: "Weak Cryptographic Hash Algorithm",
    cweId: "CWE-327",
    effortMin: 25,
    pattern: /(?:createHash\s*\(\s*["'](?:md5|sha1|rc4|des)["']|hashlib\.(?:md5|sha1)\s*\(|MessageDigest\.getInstance\s*\(\s*["'](?:MD5|SHA-1)["']\))/i,
    message: (_, line) => `Line ${line}: Deprecated cryptographic algorithm detected (MD5/SHA-1/DES). Vulnerable to collision attacks.`,
    remediation: "Upgrade to modern cryptographic algorithms like SHA-256, SHA-384, SHA-512, or bcrypt/Argon2 for passwords.",
  },
  {
    id: "S2245",
    category: "SECURITY_HOTSPOT",
    severity: "MAJOR",
    title: "Pseudorandom Number Generator Not Cryptographically Secure",
    cweId: "CWE-330",
    effortMin: 15,
    pattern: /\bMath\.random\s*\(\s*\)/,
    message: (_, line) => `Line ${line}: 'Math.random()' is a pseudo-random generator and must not be used for security-sensitive tokens or IDs.`,
    remediation: "Use cryptographically secure PRNG such as `crypto.getRandomValues()` or Node.js `crypto.randomBytes()`.",
  },
  {
    id: "S4830",
    category: "SECURITY_HOTSPOT",
    severity: "CRITICAL",
    title: "Insecure TLS/SSL Certificate Validation Disabled",
    cweId: "CWE-295",
    effortMin: 20,
    pattern: /(?:rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]0['"]|verify\s*=\s*False)/i,
    message: (_, line) => `Line ${line}: TLS certificate verification is disabled, leaving connections susceptible to Man-In-The-Middle (MITM) attacks.`,
    remediation: "Enforce strict certificate verification (`rejectUnauthorized: true`). Use valid certificates or an internal trusted CA.",
  },
  {
    id: "S5122",
    category: "SECURITY_HOTSPOT",
    severity: "MAJOR",
    title: "Permissive Cross-Origin Resource Sharing (CORS) Policy",
    cweId: "CWE-942",
    effortMin: 15,
    pattern: /(?:['"]Access-Control-Allow-Origin['"]\s*:\s*['"]\*['"]|cors\s*\(\s*\{\s*origin\s*:\s*['"]\*['"]\s*,\s*credentials\s*:\s*true)/i,
    message: (_, line) => `Line ${line}: Permissive CORS policy detected. Allowing all origins with credentials poses CSRF and data exposure risks.`,
    remediation: "Specify explicit trusted origins instead of wildcard '*' when sensitive data or credentials are involved.",
  },
  {
    id: "S1313",
    category: "SECURITY_HOTSPOT",
    severity: "MINOR",
    title: "Hardcoded IP Address Disclosed",
    cweId: "CWE-1188",
    effortMin: 10,
    pattern: /\b(?:https?:\/\/)?(?:127\.0\.0\.1|0\.0\.0\.0|192\.168\.\d+\.\d+|10\.\d+\.\d+\.\d+)(?::\d+)?\b/,
    message: (_, line) => `Line ${line}: Hardcoded loopback or private IP address detected in source code.`,
    remediation: "Use DNS hostnames or inject network configurations dynamically through environment variables.",
  },

  // ─── 3. BUGS (Reliability) ─────────────────────────────────────────
  {
    id: "S2259",
    category: "BUG",
    severity: "CRITICAL",
    title: "Potential Null Pointer / Undefined Dereference",
    effortMin: 15,
    pattern: /(?:(?:user|req|res|data|item|payload|result|doc)\.(?:length|id|name|value|data|status|body)\b(?!\?)\b.*===\s*undefined)/i,
    message: (_, line) => `Line ${line}: Property access on potentially null or undefined reference without optional chaining.`,
    remediation: "Use TypeScript optional chaining `?.` or explicit null guards (`if (!obj) return;`) before dereferencing.",
  },
  {
    id: "S3735",
    category: "BUG",
    severity: "MAJOR",
    title: "Floating Promise / Missing Rejection Handler",
    effortMin: 20,
    pattern: /\.\s*then\s*\([^)]+\)(?!\s*\.\s*catch)/,
    message: (_, line) => `Line ${line}: Promise with '.then()' missing corresponding '.catch()' handler. Rejections may crash the process.`,
    remediation: "Chain a `.catch(...)` error handler or refactor to `async/await` with `try/catch` block.",
  },
  {
    id: "S2123",
    category: "BUG",
    severity: "MAJOR",
    title: "Suspicious Equality Check on NaN or Self-Assignment",
    effortMin: 10,
    pattern: /(?:\b(\w+)\s*===\s*\1\b|\w+\s*===?\s*NaN\b)/,
    message: (_, line) => `Line ${line}: Comparing against NaN or self-comparison detected. NaN comparisons should use Number.isNaN().`,
    remediation: "Use `Number.isNaN(value)` instead of `value === NaN`, and ensure equality checks test distinct variables.",
  },
  {
    id: "S2681",
    category: "BUG",
    severity: "MAJOR",
    title: "Single-line Control Flow Without Braces Misleading Indentation",
    effortMin: 10,
    pattern: /^\s*(?:if|for|while)\s*\([^)]+\)\s+[^{\s]+.*[\r\n]+\s{4,}[a-zA-Z]/,
    message: (_, line) => `Line ${line}: Control structure without enclosing curly braces can lead to logic bugs when lines are added.`,
    remediation: "Always enclose control statements in curly braces `{ ... }`.",
  },

  // ─── 4. CODE SMELLS (Maintainability) ──────────────────────────────
  {
    id: "S107",
    category: "CODE_SMELL",
    severity: "MAJOR",
    title: "Function Has Too Many Parameters",
    effortMin: 20,
    pattern: /function\s*\w*\s*\((?:[^,)]+,){5,}[^,)]*\)|(?:const|let)\s+\w+\s*=\s*\((?:[^,)]+,){5,}[^,)]*\)\s*=>/,
    message: (_, line) => `Line ${line}: Function has more than 4 parameters. This violates the Clean Code single responsibility principle.`,
    remediation: "Refactor parameters into a typed options object or interface (e.g. `options: ScanConfig`).",
  },
  {
    id: "S2486",
    category: "CODE_SMELL",
    severity: "MAJOR",
    title: "Empty Catch Block (Silent Error Swallowing)",
    effortMin: 15,
    pattern: /catch\s*(?:\([^)]*\))?\s*\{\s*\}/,
    message: (_, line) => `Line ${line}: Empty catch block silently swallows exceptions, hiding runtime failures from logs and telemetry.`,
    remediation: "Log the exception, handle the failure explicitly, or rethrow (`console.error(err)` or `logger.warn(...)`).",
  },
  {
    id: "S1128",
    category: "CODE_SMELL",
    severity: "MINOR",
    title: "Redundant Boolean Comparison",
    effortMin: 5,
    pattern: /(?:===\s*true|!==\s*true|===\s*false|!==\s*false)\b/,
    message: (_, line) => `Line ${line}: Redundant comparison to boolean literal.`,
    remediation: "Simplify directly to `if (condition)` or `if (!condition)`.",
  },
  {
    id: "S1135",
    category: "CODE_SMELL",
    severity: "INFO",
    title: "Track Technical Debt: Unresolved TODO/FIXME",
    effortMin: 10,
    pattern: /\/\/\s*(?:TODO|FIXME|HACK|BUG)\b[:\s]/i,
    message: (_, line) => `Line ${line}: Unresolved TODO/FIXME comment indicates unfinished logic or deferred refactoring.`,
    remediation: "Complete the pending implementation or track as a formal issue ticket in the project backlog.",
  },
  {
    id: "S125",
    category: "CODE_SMELL",
    severity: "MINOR",
    title: "Sections of Code Commented Out",
    effortMin: 5,
    pattern: /^\s*\/\/\s*(?:const|let|var|function|import|export|class|if|return)\b/,
    message: (_, line) => `Line ${line}: Commented-out code bloat creates confusion and technical debt.`,
    remediation: "Remove unused commented-out code. Version control (git) preserves historical code states safely.",
  },
];

export class CodeQualityAnalyzer {
  /**
   * Replaces comment contents with spaces while preserving line breaks and character positions,
   * ensuring line and column coordinates for non-comment code remain completely intact.
   */
  public static stripCommentsPreservingLayout(source: string): string {
    const chars = source.split("");
    let inBlock = false;
    let inString: string | null = null;

    for (let i = 0; i < chars.length; i++) {
      const c = chars[i];
      const next = chars[i + 1];

      // String literal boundary check
      if (!inBlock && (c === '"' || c === "'" || c === "`")) {
        const isEscaped = i > 0 && chars[i - 1] === "\\";
        if (!isEscaped) {
          if (!inString) {
            inString = c;
          } else if (c === inString) {
            inString = null;
          }
        }
        continue;
      }

      if (!inString) {
        // Block comment start /*
        if (!inBlock && c === "/" && next === "*") {
          inBlock = true;
          chars[i] = " ";
          chars[i + 1] = " ";
          i++;
          continue;
        }

        // Block comment end */
        if (inBlock && c === "*" && next === "/") {
          inBlock = false;
          chars[i] = " ";
          chars[i + 1] = " ";
          i++;
          continue;
        }

        // Inside block comment
        if (inBlock) {
          if (c !== "\n" && c !== "\r") {
            chars[i] = " ";
          }
          continue;
        }

        // Line comment // or #
        if ((c === "/" && next === "/") || c === "#") {
          while (i < chars.length && chars[i] !== "\n" && chars[i] !== "\r") {
            chars[i] = " ";
            i++;
          }
          continue;
        }
      }
    }

    return chars.join("");
  }

  /**
   * Analyzes source code for Code Smells, Bugs, Vulnerabilities, and Security Hotspots.
   * Calculates LOC, Cyclomatic Complexity, Cognitive Complexity, Technical Debt,
   * Sonar Ratings (A-E), and evaluates SonarQube Quality Gate conditions.
   */
  public static analyzeCode(
    sourceCode: string,
    fileName: string = "source.ts",
    language: string = "typescript"
  ): CodeQualityReport {
    const rawLines = sourceCode.split(/\r?\n/);
    const totalLines = rawLines.length;

    let commentLines = 0;
    let blankLines = 0;
    let inBlockComment = false;

    // Line metrics calculation
    for (const line of rawLines) {
      const trimmed = line.trim();
      if (!trimmed) {
        blankLines++;
        continue;
      }

      if (inBlockComment) {
        commentLines++;
        if (trimmed.includes("*/")) {
          inBlockComment = false;
        }
        continue;
      }

      if (trimmed.startsWith("/*")) {
        commentLines++;
        if (!trimmed.includes("*/")) {
          inBlockComment = true;
        }
        continue;
      }

      if (trimmed.startsWith("//") || trimmed.startsWith("#")) {
        commentLines++;
        continue;
      }
    }

    const linesOfCode = Math.max(1, totalLines - commentLines - blankLines);

    // Cyclomatic & Cognitive Complexity calculation
    let cyclomaticComplexity = 1; // Base complexity for file/entrypoint
    let cognitiveComplexity = 0;
    let currentNesting = 0;

    for (const line of rawLines) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("//") || trimmed.startsWith("#") || trimmed.startsWith("/*")) {
        continue;
      }

      // Track nesting depth via brace counts
      const openBraces = (trimmed.match(/\{/g) || []).length;
      const closeBraces = (trimmed.match(/\}/g) || []).length;

      // Decision point keywords for Cyclomatic complexity
      const branchMatches = trimmed.match(/\b(if|else\s+if|for|while|case|catch)\b|\?\s*[^:]+\s*:|&&|\|\|/g);
      if (branchMatches) {
        cyclomaticComplexity += branchMatches.length;

        // Cognitive complexity penalizes deeper nesting
        for (const match of branchMatches) {
          if (match !== "&&" && match !== "||") {
            cognitiveComplexity += 1 + currentNesting;
          } else {
            cognitiveComplexity += 1;
          }
        }
      }

      currentNesting = Math.max(0, currentNesting + openBraces - closeBraces);
    }

    // SAST Rules execution with comment-stripping defense
    const issues: CodeIssue[] = [];
    let issueCounter = 1;

    const strippedCode = this.stripCommentsPreservingLayout(sourceCode);
    const strippedLines = strippedCode.split(/\r?\n/);

    rawLines.forEach((rawLineText, idx) => {
      const lineNum = idx + 1;
      const strippedLineText = strippedLines[idx] || "";
      const trimmedRaw = rawLineText.trim();
      const trimmedStripped = strippedLineText.trim();
      if (!trimmedRaw) return;

      for (const rule of SAST_RULES) {
        const isCommentRule = rule.id === "S1135" || rule.id === "S125";
        const targetText = isCommentRule ? rawLineText : strippedLineText;

        if (!isCommentRule && !trimmedStripped) {
          continue; // Entire line was comment or blank, skip code vulnerability rules
        }

        const match = rule.pattern.exec(targetText);
        if (match) {
          issues.push({
            id: `ISSUE-${issueCounter++}`,
            category: rule.category,
            severity: rule.severity,
            ruleId: rule.id,
            title: rule.title,
            message: rule.message(match, lineNum),
            line: lineNum,
            column: match.index + 1,
            snippet: rawLineText.trim().slice(0, 120),
            filePath: fileName,
            cweId: rule.cweId,
            effortMin: rule.effortMin,
            remediation: rule.remediation,
          });
        }
      }
    });

    // ─── 4. AST-Based Syntax Tree SAST Analysis (TypeScript / JavaScript) ──
    const isJsTs =
      fileName.endsWith(".ts") ||
      fileName.endsWith(".tsx") ||
      fileName.endsWith(".js") ||
      fileName.endsWith(".jsx") ||
      ["typescript", "javascript", "ts", "js", "tsx", "jsx"].includes(language.toLowerCase());

    if (isJsTs) {
      try {
        const astIssues = AstQualityAnalyzer.analyzeAst(sourceCode, fileName);
        for (const astIssue of astIssues) {
          // Avoid duplicate report if already flagged on the same line with same rule
          const alreadyFlagged = issues.some(
            (i) => i.line === astIssue.line && i.ruleId === astIssue.ruleId
          );
          if (!alreadyFlagged) {
            issues.push(astIssue);
          }
        }
      } catch {
        // Fall back gracefully to regex analysis
      }
    }

    // Check for high Cyclomatic complexity smell
    if (cyclomaticComplexity > 15) {
      issues.push({
        id: `ISSUE-${issueCounter++}`,
        category: "CODE_SMELL",
        severity: cyclomaticComplexity > 25 ? "CRITICAL" : "MAJOR",
        ruleId: "S3776",
        title: "Cognitive/Cyclomatic Complexity Is Too High",
        message: `File cyclomatic complexity is ${cyclomaticComplexity} (threshold: 15). High complexity leads to low maintainability and higher defect rate.`,
        line: 1,
        snippet: `Cyclomatic Complexity: ${cyclomaticComplexity}`,
        filePath: fileName,
        effortMin: Math.min(120, (cyclomaticComplexity - 15) * 10),
        remediation: "Decompose complex logic into smaller single-responsibility helper functions.",
      });
    }

    // Counts breakdown
    let bugsCount = 0;
    let vulnsCount = 0;
    let smellsCount = 0;
    let hotspotsCount = 0;
    let blockerCount = 0;
    let criticalCount = 0;
    let totalEffortMin = 0;

    for (const issue of issues) {
      totalEffortMin += issue.effortMin;
      if (issue.severity === "BLOCKER") blockerCount++;
      if (issue.severity === "CRITICAL") criticalCount++;

      switch (issue.category) {
        case "BUG":
          bugsCount++;
          break;
        case "VULNERABILITY":
          vulnsCount++;
          break;
        case "CODE_SMELL":
          smellsCount++;
          break;
        case "SECURITY_HOTSPOT":
          hotspotsCount++;
          break;
      }
    }

    // Technical debt ratio (%): effort required to fix debt vs estimated effort to rewrite (30 min per LOC)
    const estimatedDevEffortMin = Math.max(60, linesOfCode * 30);
    const technicalDebtRatio = Number(((totalEffortMin / estimatedDevEffortMin) * 100).toFixed(1));

    // Sonar Ratings Calculation (A = best, E = worst)
    const securityRating: SonarRating =
      vulnsCount === 0 ? "A" : blockerCount > 0 ? "E" : criticalCount > 0 ? "D" : "C";

    const reliabilityRating: SonarRating =
      bugsCount === 0 ? "A" : bugsCount > 5 ? "E" : bugsCount > 2 ? "D" : "C";

    const maintainabilityRating: SonarRating =
      technicalDebtRatio <= 5 ? "A" : technicalDebtRatio <= 10 ? "B" : technicalDebtRatio <= 20 ? "C" : technicalDebtRatio <= 50 ? "D" : "E";

    const hotspotsRating: SonarRating =
      hotspotsCount === 0 ? "A" : hotspotsCount > 3 ? "D" : "C";

    // Quality Gate Evaluation
    const qualityGateConditions: QualityGateCondition[] = [
      {
        metric: "New Blocker Vulnerabilities",
        actual: blockerCount,
        threshold: 0,
        passed: blockerCount === 0,
      },
      {
        metric: "Critical Security Issues",
        actual: criticalCount,
        threshold: 0,
        passed: criticalCount === 0,
      },
      {
        metric: "Reliability Bugs",
        actual: bugsCount,
        threshold: 0,
        passed: bugsCount === 0,
      },
      {
        metric: "Technical Debt Ratio",
        actual: `${technicalDebtRatio}%`,
        threshold: "5.0%",
        passed: technicalDebtRatio <= 5.0,
      },
    ];

    const qualityGate: QualityGateStatus = qualityGateConditions.every((c) => c.passed)
      ? "PASSED"
      : "FAILED";

    return {
      fileName,
      language,
      linesOfCode,
      commentLines,
      blankLines,
      cyclomaticComplexity,
      cognitiveComplexity,
      technicalDebtMin: totalEffortMin,
      technicalDebtRatio,
      qualityGate,
      qualityGateConditions,
      ratings: {
        security: securityRating,
        reliability: reliabilityRating,
        maintainability: maintainabilityRating,
        hotspots: hotspotsRating,
      },
      counts: {
        bugs: bugsCount,
        vulnerabilities: vulnsCount,
        codeSmells: smellsCount,
        securityHotspots: hotspotsCount,
        totalIssues: issues.length,
        blockerCount,
        criticalCount,
      },
      issues,
    };
  }
}
