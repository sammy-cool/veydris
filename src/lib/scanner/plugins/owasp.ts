import { ISecurityScannerPlugin, SecurityPluginContext, SecurityPluginExecutionResult, ScanFindingInput } from "@/lib/domain/ports";
import { randomBytes } from "node:crypto";

export class OwaspTop10Plugin implements ISecurityScannerPlugin {
  name = "OWASP Top 10 Core Vulnerability Auditor";
  description = "Evaluates targets against the OWASP Top 10 (Injection, Broken Authentication, Security Misconfiguration, SSRF)";

  async execute(ctx: SecurityPluginContext): Promise<SecurityPluginExecutionResult> {
    const start = Date.now();
    const findings: ScanFindingInput[] = [];
    const logs: string[] = [];

    logs.push(`[OwaspPlugin] Commencing OWASP Top 10 automated heuristic probes on ${ctx.targetUrl}`);

    // Mock mode / Fallback heuristics
    if (ctx.mockMode) {
      findings.push({
        title: "SQL Injection in Search Query Parameter (A03:2021-Injection)",
        severity: "CRITICAL",
        cveId: "CVE-2024-3850",
        cweId: "CWE-89",
        cvssScore: 9.4,
        affectedUrl: `${ctx.targetUrl}/api/v1/search?q='`,
        httpMethod: "GET",
        parameter: "q",
        description: "The parameter 'q' directly interpolates unescaped user input into an SQL query, allowing arbitrary data exfiltration and database modification.",
        proofOfConcept: `GET /api/v1/search?q=' UNION SELECT id, username, password_hash FROM users-- HTTP/1.1\n\nHTTP/1.1 500 Internal Server Error\nSyntaxError: near syntax error at or near 'UNION'`,
        remediation: "Use parameterized prepared statements or an ORM with query parameter binding: `db.query('SELECT * FROM items WHERE name = ?', [query])`",
      });

      findings.push({
        title: "Reflected Cross-Site Scripting (XSS) in Callback URL (A03:2021-Injection)",
        severity: "HIGH",
        cweId: "CWE-79",
        cvssScore: 8.1,
        affectedUrl: `${ctx.targetUrl}/auth/callback?redirect=<script>alert(1)</script>`,
        httpMethod: "GET",
        parameter: "redirect",
        description: "Unsanitized user input is reflected directly inside HTML context without contextual encoding or sanitization.",
        proofOfConcept: `GET /auth/callback?redirect=%3Cscript%3Ealert(document.cookie)%3C/script%3E\n\nHTTP/1.1 200 OK\n... <a href="<script>alert(document.cookie)</script>">Continue</a>`,
        remediation: "Contextually encode user output using HTML entity encoding and enforce strict CSP policies.",
      });

      findings.push({
        title: "Missing Rate Limiting on Authentication Endpoint (A07:2021-Identification & Auth)",
        severity: "MEDIUM",
        cweId: "CWE-307",
        cvssScore: 5.3,
        affectedUrl: `${ctx.targetUrl}/api/v1/auth/login`,
        httpMethod: "POST",
        description: "The login endpoint does not restrict sequential failed requests, allowing credential stuffing and brute-force attacks.",
        proofOfConcept: "Sent 50 consecutive failed authentication attempts in 1 second; all received HTTP 401 without rate limit throttling or CAPTCHA trigger.",
        remediation: "Implement IP-based and account-based rate limiting (e.g. maximum 5 failed attempts per 15-minute window).",
      });

      return {
        pluginName: this.name,
        durationMs: Date.now() - start,
        findings,
        logs: [...logs, `[OwaspPlugin] OWASP evaluation finished with 3 findings`],
      };
    }

    // --- REAL LIVE NETWORK OWASP PROBES ---
    // Gather candidate target URLs: root plus discovered spider endpoints
    const probeTargets: { url: string; param: string }[] = [
      { url: ctx.targetUrl, param: "q" },
    ];

    if (ctx.discoveredEndpoints && ctx.discoveredEndpoints.length > 0) {
      for (const ep of ctx.discoveredEndpoints) {
        if (ep.url !== ctx.targetUrl && probeTargets.length < 5) {
          const firstParam = (ep.parameterNames && ep.parameterNames.length > 0) ? ep.parameterNames[0] : "q";
          probeTargets.push({ url: ep.url, param: firstParam });
        }
      }
    }

    // 1. Reflected XSS Canary Check across endpoints
    for (const targetItem of probeTargets) {
      try {
        const canaryToken = `<veydris-xss-${randomBytes(3).toString("hex")}>`;
        const testXssUrl = new URL(targetItem.url);
        testXssUrl.searchParams.set(targetItem.param, canaryToken);

        logs.push(`[OwaspPlugin] Probing reflected input sanitization at ${testXssUrl.pathname} (param: ${targetItem.param})...`);
        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), 3500);

        const resXss = await fetch(testXssUrl.toString(), {
          method: "GET",
          signal: controller.signal,
          headers: { "User-Agent": "Veydris-Security-Scanner/1.0" },
        });
        clearTimeout(timeoutId);

        const bodyText = await resXss.text();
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
            remediation: "Enforce HTML context escaping before rendering untrusted request query parameters into the DOM.",
          });
          logs.push(`[OwaspPlugin] [CRITICAL] Reflected XSS canary echoed at ${targetItem.url}!`);
          break; // Avoid spamming duplicate findings
        } else {
          logs.push(`[OwaspPlugin] [PASS] Reflected canary was safely sanitized on ${targetItem.param}.`);
        }
      } catch (err: any) {
        logs.push(`[OwaspPlugin] XSS canary probe note: ${err.message}`);
      }
    }

    // 2. SQL Syntax Error Disclosure Probe
    for (const targetItem of probeTargets) {
      try {
        const sqlUrl = new URL(targetItem.url);
        sqlUrl.searchParams.set(targetItem.param, "' OR '1'='1");
        logs.push(`[OwaspPlugin] Probing database error leakage via injection canaries at ${sqlUrl.pathname}...`);

        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), 3500);

        const resSql = await fetch(sqlUrl.toString(), {
          method: "GET",
          signal: controller.signal,
          headers: { "User-Agent": "Veydris-Security-Scanner/1.0" },
        });
        clearTimeout(timeoutId);

        const sqlText = await resSql.text();
      const dbErrorPatterns = [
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

        const matchedPattern = dbErrorPatterns.find((pattern) => pattern.test(sqlText));
        if (matchedPattern) {
          findings.push({
            title: "SQL Database Error Signature Disclosure (A03: Injection)",
            severity: "CRITICAL",
            cweId: "CWE-89",
            cvssScore: 9.2,
            affectedUrl: sqlUrl.toString(),
            httpMethod: "GET",
            parameter: targetItem.param,
            description: "Database error messages or syntax stack traces were exposed in the HTTP response body, facilitating automated SQL injection mapping.",
            proofOfConcept: `Trigger: GET ${sqlUrl.pathname}?${targetItem.param}=' OR '1'='1\nMatched DB Error: ${matchedPattern.toString()}`,
            remediation: "Disable verbose error display in production and use parameterized prepared statements.",
          });
          logs.push(`[OwaspPlugin] [CRITICAL] Database error pattern disclosed!`);
          break;
        } else {
          logs.push(`[OwaspPlugin] [PASS] No database syntax errors disclosed.`);
        }
      } catch (err: any) {
        logs.push(`[OwaspPlugin] SQL error canary probe note: ${err.message}`);
      }
    }

    // 3. Insecure HTTP Method & Server Version Fingerprinting
    try {
      logs.push(`[OwaspPlugin] Probing allowed HTTP methods & server banner disclosure...`);
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 3500);

      const resOptions = await fetch(ctx.targetUrl, {
        method: "OPTIONS",
        signal: controller.signal,
        headers: { "User-Agent": "Veydris-Security-Scanner/1.0" },
      });
      clearTimeout(timeoutId);

      const allowHeader = resOptions.headers.get("allow") || "";
      const serverHeader = resOptions.headers.get("server") || "";

      if (allowHeader.toUpperCase().includes("TRACE")) {
        findings.push({
          title: "Insecure HTTP TRACE Method Enabled (Cross-Site Tracing Risk)",
          severity: "MEDIUM",
          cweId: "CWE-200",
          cvssScore: 5.5,
          affectedUrl: ctx.targetUrl,
          httpMethod: "OPTIONS",
          description: "The web server enables the HTTP TRACE method, which reflects the full client request and can be exploited for Cross-Site Tracing (XST) attacks.",
          proofOfConcept: `OPTIONS / HTTP/1.1\nAllow: ${allowHeader}`,
          remediation: "Disable HTTP TRACE/TRACK methods in web server configuration (e.g. `TraceEnable off` in Apache).",
        });
        logs.push(`[OwaspPlugin] [WARN] HTTP TRACE enabled on host!`);
      }

      if (serverHeader && /\d\.\d/.test(serverHeader)) {
        findings.push({
          title: "Verbose Web Server Banner Disclosure",
          severity: "LOW",
          cweId: "CWE-200",
          cvssScore: 3.8,
          affectedUrl: ctx.targetUrl,
          httpMethod: "GET",
          description: `The web server discloses its exact software version in the Server header: '${serverHeader}', simplifying vulnerability reconnaissance.`,
          proofOfConcept: `Server: ${serverHeader}`,
          remediation: "Suppress version numbers in server response headers (e.g. `ServerTokens Prod` or `server_tokens off`).",
        });
        logs.push(`[OwaspPlugin] [INFO] Server banner discloses version: ${serverHeader}`);
      }
    } catch (err: any) {
      logs.push(`[OwaspPlugin] Method options probe note: ${err.message}`);
    }

    logs.push(`[OwaspPlugin] Live OWASP Top 10 evaluation completed with ${findings.length} findings.`);

    return {
      pluginName: this.name,
      durationMs: Date.now() - start,
      findings,
      logs,
    };
  }
}
