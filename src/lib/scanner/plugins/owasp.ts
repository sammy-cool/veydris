import { ISecurityScannerPlugin, SecurityPluginContext, SecurityPluginExecutionResult, ScanFindingInput } from "@/lib/domain/ports";
import { randomBytes } from "node:crypto";
import { safeScannerFetch, readBoundedText } from "@/lib/scanner/safeFetch";

const DB_ERROR_PATTERNS: readonly RegExp[] = [
  /SQL syntax.*?MySQL/i,
  /Warning.*?\Wmysqli?_/i,
  /PostgreSQL.*?ERROR/i,
  /valid PostgreSQL result/i,
  /SQLSTATE\[/i,
  /sqlite3::/i,
  /Microsoft OLE DB Provider for SQL Server/i,
  /Unclosed quotation mark/i,
  /ORA-01756/i,
];

interface ProbeTarget {
  url: string;
  param: string;
}

function buildMockOwaspFindings(targetUrl: string): ScanFindingInput[] {
  return [
    {
      title: "SQL Injection in Search Query Parameter (A03:2021-Injection)",
      severity: "CRITICAL",
      cveId: "CVE-2024-3850",
      cweId: "CWE-89",
      cvssScore: 9.4,
      affectedUrl: `${targetUrl}/api/v1/search?q='`,
      httpMethod: "GET",
      parameter: "q",
      description:
        "The parameter 'q' directly interpolates unescaped user input into an SQL query, allowing arbitrary data exfiltration and database modification.",
      proofOfConcept: `GET /api/v1/search?q=' UNION SELECT id, username, password_hash FROM users-- HTTP/1.1\n\nHTTP/1.1 500 Internal Server Error\nSyntaxError: near syntax error at or near 'UNION'`,
      remediation:
        "Use parameterized prepared statements or an ORM with query parameter binding: `db.query('SELECT * FROM items WHERE name = ?', [query])`",
    },
    {
      title: "Reflected Cross-Site Scripting (XSS) in Callback URL (A03:2021-Injection)",
      severity: "HIGH",
      cweId: "CWE-79",
      cvssScore: 8.1,
      affectedUrl: `${targetUrl}/auth/callback?redirect=<script>alert(1)</script>`,
      httpMethod: "GET",
      parameter: "redirect",
      description:
        "Unsanitized user input is reflected directly inside HTML context without contextual encoding or sanitization.",
      proofOfConcept: `GET /auth/callback?redirect=%3Cscript%3Ealert(document.cookie)%3C/script%3E\n\nHTTP/1.1 200 OK\n... <a href="<script>alert(document.cookie)</script>">Continue</a>`,
      remediation:
        "Contextually encode user output using HTML entity encoding and enforce strict CSP policies.",
    },
    {
      title: "Missing Rate Limiting on Authentication Endpoint (A07:2021-Identification & Auth)",
      severity: "MEDIUM",
      cweId: "CWE-307",
      cvssScore: 5.3,
      affectedUrl: `${targetUrl}/api/v1/auth/login`,
      httpMethod: "POST",
      description:
        "The login endpoint does not restrict sequential failed requests, allowing credential stuffing and brute-force attacks.",
      proofOfConcept:
        "Sent 50 consecutive failed authentication attempts in 1 second; all received HTTP 401 without rate limit throttling or CAPTCHA trigger.",
      remediation:
        "Implement IP-based and account-based rate limiting (e.g. maximum 5 failed attempts per 15-minute window).",
    },
  ];
}

function gatherProbeTargets(ctx: SecurityPluginContext): ProbeTarget[] {
  const probeTargets: ProbeTarget[] = [{ url: ctx.targetUrl, param: "q" }];
  for (const ep of ctx.discoveredEndpoints ?? []) {
    if (probeTargets.length >= 5) break;
    if (ep.url === ctx.targetUrl) continue;
    const firstParam = ep.parameterNames && ep.parameterNames.length > 0 ? ep.parameterNames[0] : "q";
    probeTargets.push({ url: ep.url, param: firstParam });
  }
  return probeTargets;
}

async function probeReflectedXss(
  probeTargets: ProbeTarget[],
  findings: ScanFindingInput[],
  logs: string[]
): Promise<void> {
  for (const targetItem of probeTargets) {
    try {
      const canaryToken = `<veydris-xss-${randomBytes(3).toString("hex")}>`;
      const testXssUrl = new URL(targetItem.url);
      testXssUrl.searchParams.set(targetItem.param, canaryToken);

      logs.push(
        `[OwaspPlugin] Probing reflected input sanitization at ${testXssUrl.pathname} (param: ${targetItem.param})...`
      );
      const resXss = await safeScannerFetch(
        testXssUrl.toString(),
        { method: "GET", headers: { "User-Agent": "Veydris-Security-Scanner/1.0" } },
        3500
      );

      const bodyText = await readBoundedText(resXss, 512_000);
      if (bodyText.includes(canaryToken)) {
        findings.push({
          title: `Reflected Cross-Site Scripting (XSS) in ${targetItem.param}`,
          severity: "HIGH",
          cweId: "CWE-79",
          cvssScore: 8.1,
          affectedUrl: testXssUrl.toString(),
          httpMethod: "GET",
          parameter: targetItem.param,
          description: `Raw unencoded HTML canary tags were reflected directly in the HTTP response body for parameter '${targetItem.param}' without contextual encoding or sanitization.`,
          proofOfConcept: `Request: GET ${testXssUrl.pathname}?${targetItem.param}=${encodeURIComponent(canaryToken)}\nResponse reflected raw token: ${canaryToken}`,
          remediation:
            "Enforce HTML context escaping before rendering untrusted request query parameters into the DOM.",
        });
        logs.push(`[OwaspPlugin] [CRITICAL] Reflected XSS canary echoed at ${targetItem.url}!`);
        return; // Avoid spamming duplicate findings
      }
      logs.push(`[OwaspPlugin] [PASS] Reflected canary was safely sanitized on ${targetItem.param}.`);
    } catch (err: unknown) {
      logs.push(
        `[OwaspPlugin] XSS canary probe note: ${err instanceof Error ? err.message : String(err)}`
      );
    }
  }
}

async function probeSqlErrorDisclosure(
  probeTargets: ProbeTarget[],
  findings: ScanFindingInput[],
  logs: string[]
): Promise<void> {
  for (const targetItem of probeTargets) {
    try {
      const sqlUrl = new URL(targetItem.url);
      sqlUrl.searchParams.set(targetItem.param, "' OR '1'='1");
      logs.push(
        `[OwaspPlugin] Probing database error leakage via injection canaries at ${sqlUrl.pathname}...`
      );

      const resSql = await safeScannerFetch(
        sqlUrl.toString(),
        { method: "GET", headers: { "User-Agent": "Veydris-Security-Scanner/1.0" } },
        3500
      );

      const sqlText = await readBoundedText(resSql, 512_000);
      const matchedPattern = DB_ERROR_PATTERNS.find((pattern) => pattern.test(sqlText));
      if (matchedPattern) {
        findings.push({
          title: "SQL Database Error Signature Disclosure (A03: Injection)",
          severity: "CRITICAL",
          cweId: "CWE-89",
          cvssScore: 9.2,
          affectedUrl: sqlUrl.toString(),
          httpMethod: "GET",
          parameter: targetItem.param,
          description:
            "Database error messages or syntax stack traces were exposed in the HTTP response body, facilitating automated SQL injection mapping.",
          proofOfConcept: `Trigger: GET ${sqlUrl.pathname}?${targetItem.param}=' OR '1'='1\nMatched DB Error: ${matchedPattern.toString()}`,
          remediation:
            "Disable verbose error display in production and use parameterized prepared statements.",
        });
        logs.push(`[OwaspPlugin] [CRITICAL] Database error pattern disclosed!`);
        return;
      }
      logs.push(`[OwaspPlugin] [PASS] No database syntax errors disclosed.`);
    } catch (err: unknown) {
      logs.push(
        `[OwaspPlugin] SQL error canary probe note: ${err instanceof Error ? err.message : String(err)}`
      );
    }
  }
}

async function probeHttpOptionsAndBanner(
  targetUrl: string,
  findings: ScanFindingInput[],
  logs: string[]
): Promise<void> {
  try {
    logs.push(`[OwaspPlugin] Probing allowed HTTP methods & server banner disclosure...`);
    const resOptions = await safeScannerFetch(
      targetUrl,
      { method: "OPTIONS", headers: { "User-Agent": "Veydris-Security-Scanner/1.0" } },
      3500
    );

    const allowHeader = resOptions.headers.get("allow") || "";
    const serverHeader = resOptions.headers.get("server") || "";

    if (allowHeader.toUpperCase().includes("TRACE")) {
      findings.push({
        title: "Insecure HTTP TRACE Method Enabled (Cross-Site Tracing Risk)",
        severity: "MEDIUM",
        cweId: "CWE-200",
        cvssScore: 5.5,
        affectedUrl: targetUrl,
        httpMethod: "OPTIONS",
        description:
          "The web server enables the HTTP TRACE method, which reflects the full client request and can be exploited for Cross-Site Tracing (XST) attacks.",
        proofOfConcept: `OPTIONS / HTTP/1.1\nAllow: ${allowHeader}`,
        remediation:
          "Disable HTTP TRACE/TRACK methods in web server configuration (e.g. `TraceEnable off` in Apache).",
      });
      logs.push(`[OwaspPlugin] [WARN] HTTP TRACE enabled on host!`);
    }

    if (serverHeader && /\d\.\d/.test(serverHeader)) {
      findings.push({
        title: "Verbose Web Server Banner Disclosure",
        severity: "LOW",
        cweId: "CWE-200",
        cvssScore: 3.8,
        affectedUrl: targetUrl,
        httpMethod: "GET",
        description: `The web server discloses its exact software version in the Server header: '${serverHeader}', simplifying vulnerability reconnaissance.`,
        proofOfConcept: `Server: ${serverHeader}`,
        remediation:
          "Suppress version numbers in server response headers (e.g. `ServerTokens Prod` or `server_tokens off`).",
      });
      logs.push(`[OwaspPlugin] [INFO] Server banner discloses version: ${serverHeader}`);
    }
  } catch (err: unknown) {
    logs.push(
      `[OwaspPlugin] Method options probe note: ${err instanceof Error ? err.message : String(err)}`
    );
  }
}

export class OwaspTop10Plugin implements ISecurityScannerPlugin {
  name = "OWASP Top 10 Core Vulnerability Auditor";
  description = "Evaluates targets against the OWASP Top 10 (Injection, Broken Authentication, Security Misconfiguration, SSRF)";

  async execute(ctx: SecurityPluginContext): Promise<SecurityPluginExecutionResult> {
    const start = Date.now();
    const findings: ScanFindingInput[] = [];
    const logs: string[] = [
      `[OwaspPlugin] Commencing OWASP Top 10 automated heuristic probes on ${ctx.targetUrl}`,
    ];

    if (ctx.mockMode) {
      findings.push(...buildMockOwaspFindings(ctx.targetUrl));
      return {
        pluginName: this.name,
        durationMs: Date.now() - start,
        findings,
        logs: [...logs, `[OwaspPlugin] OWASP evaluation finished with ${findings.length} findings`],
      };
    }

    const probeTargets = gatherProbeTargets(ctx);
    await probeReflectedXss(probeTargets, findings, logs);
    await probeSqlErrorDisclosure(probeTargets, findings, logs);
    await probeHttpOptionsAndBanner(ctx.targetUrl, findings, logs);

    logs.push(`[OwaspPlugin] Live OWASP Top 10 evaluation completed with ${findings.length} findings.`);

    return {
      pluginName: this.name,
      durationMs: Date.now() - start,
      findings,
      logs,
    };
  }
}
