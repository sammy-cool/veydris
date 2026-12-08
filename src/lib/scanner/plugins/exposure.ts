import { ISecurityScannerPlugin, SecurityPluginContext, SecurityPluginExecutionResult, ScanFindingInput } from "@/lib/domain/ports";
import { safeScannerFetch, readBoundedText } from "@/lib/scanner/safeFetch";

export class ExposureScannerPlugin implements ISecurityScannerPlugin {
  name = "Sensitive Exposure & Secret Leakage Auditor";
  description = "Scans for publicly exposed configuration files, .git repositories, backup artifacts, and environment secrets";

  async execute(ctx: SecurityPluginContext): Promise<SecurityPluginExecutionResult> {
    const start = Date.now();
    const findings: ScanFindingInput[] = [];
    const logs: string[] = [];

    logs.push(`[ExposurePlugin] Probing sensitive file paths for ${ctx.targetUrl}`);

    // If mock mode or fallback
    if (ctx.mockMode) {
      findings.push({
        title: "Exposed Git Repository Configuration (.git/HEAD)",
        severity: "CRITICAL",
        cweId: "CWE-538",
        cvssScore: 9.8,
        affectedUrl: `${ctx.targetUrl}/.git/HEAD`,
        httpMethod: "GET",
        description: "The application allows unauthenticated direct reading of the .git repository metadata, allowing attackers to download full source code and commit history.",
        proofOfConcept: `GET /.git/HEAD HTTP/1.1\nHost: target\n\nHTTP/1.1 200 OK\nref: refs/heads/main`,
        remediation: "Block all access to hidden dotfiles (e.g. `location ~ /\\.git { deny all; }` in NGINX).",
      });

      findings.push({
        title: "Publicly Accessible Environment File (.env)",
        severity: "CRITICAL",
        cweId: "CWE-552",
        cvssScore: 9.9,
        affectedUrl: `${ctx.targetUrl}/.env`,
        httpMethod: "GET",
        description: "An environment configuration file containing database credentials, API secret keys, and JWT secrets is accessible via the web root.",
        proofOfConcept: `GET /.env HTTP/1.1\n\nHTTP/1.1 200 OK\nDATABASE_URL=postgres://... \nJWT_SECRET=...`,
        remediation: "Move sensitive configuration files outside the web root and configure server deny rules.",
      });

      return {
        pluginName: this.name,
        durationMs: Date.now() - start,
        findings,
        logs: [...logs, `[ExposurePlugin] Exposure audit finished: 2 critical findings discovered`],
      };
    }

    const testPaths = [
      { path: "/.env", title: "Public Environment File (.env)", severity: "CRITICAL" as const, cwe: "CWE-552", score: 9.9 },
      { path: "/.git/HEAD", title: "Exposed Git Repository (.git/HEAD)", severity: "CRITICAL" as const, cwe: "CWE-538", score: 9.8 },
      { path: "/wp-config.php.bak", title: "Backup Configuration File", severity: "HIGH" as const, cwe: "CWE-530", score: 7.5 },
      { path: "/server-status", title: "Apache Server Status Disclosure", severity: "LOW" as const, cwe: "CWE-200", score: 3.5 },
    ];

    for (const item of testPaths) {
      await this.probeSensitivePath(ctx.targetUrl, item, findings, logs);
    }

    logs.push(`[ExposurePlugin] Sensitive exposure audit finished with ${findings.length} findings.`);

    return {
      pluginName: this.name,
      durationMs: Date.now() - start,
      findings,
      logs,
    };
  }

  private isConfirmedExposure(pathName: string, contentType: string, text: string): boolean {
    const isHtml = contentType.includes("text/html") || /^\s*<(!doctype|html|head|body)/i.test(text);
    if (pathName.includes("server-status")) {
      return text.includes("Apache Server Status") || text.includes("Server Version");
    }
    if (isHtml) return false;
    if (pathName.includes(".git")) return text.includes("ref: refs/");
    if (pathName.includes(".env")) {
      return (
        /(?:DATABASE_URL|SECRET|TOKEN|API_KEY|APP_KEY|PORT|PASSWORD|JWT|AWS_)\s*=/i.test(text) ||
        /^[ \t]*[A-Z0-9_]{3,}[ \t]*=[ \t]*['"]?[^\s'"]+/m.test(text)
      );
    }
    if (pathName.includes(".bak")) {
      return text.includes("<?php") || text.includes("define(") || text.includes("DB_");
    }
    return false;
  }

  private async probeSensitivePath(
    targetUrl: string,
    item: { path: string; title: string; severity: "CRITICAL" | "HIGH" | "LOW"; cwe: string; score: number },
    findings: ScanFindingInput[],
    logs: string[]
  ): Promise<void> {
    try {
      const fullUrl = new URL(item.path, targetUrl).toString();
      const res = await safeScannerFetch(
        fullUrl,
        {
          method: "GET",
          headers: { "User-Agent": "Veydris-Security-Scanner/1.0" },
        },
        2000
      );
      logs.push(`[ExposurePlugin] Probed ${item.path} (HTTP ${res.status})`);

      if (res.status !== 200) {
        await res.body?.cancel().catch(() => {});
        return;
      }

      const contentType = (res.headers.get("content-type") || "").toLowerCase();
      const text = await readBoundedText(res, 65_536);

      if (this.isConfirmedExposure(item.path, contentType, text)) {
        logs.push(`[ExposurePlugin] [CRITICAL] Sensitive resource exposure confirmed at ${item.path}!`);
        findings.push({
          title: item.title,
          severity: item.severity,
          cweId: item.cwe,
          cvssScore: item.score,
          affectedUrl: fullUrl,
          httpMethod: "GET",
          description: `Accessible sensitive resource detected at path ${item.path}`,
          proofOfConcept: `GET ${item.path} HTTP/1.1\nHTTP/1.1 200 OK\n${text.slice(0, 150)}...`,
          remediation: `Deny public access to ${item.path} via web server access control lists.`,
        });
      }
    } catch (e: unknown) {
      logs.push(`[ExposurePlugin] Path ${item.path} unreachable: ${e instanceof Error ? e.message : String(e)}`);
    }
  }
}
