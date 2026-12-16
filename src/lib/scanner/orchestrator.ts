import { ISecurityScannerPlugin, SecurityPluginContext, ScanFindingInput } from "@/lib/domain/ports";
import { SecurityHeadersPlugin } from "./plugins/headers";
import { ExposureScannerPlugin } from "./plugins/exposure";
import { OwaspTop10Plugin } from "./plugins/owasp";
import { DnsSecurityPlugin } from "./plugins/dns";
import { CustomRulesScannerPlugin } from "./customRulesEngine";
import { WebSocketSecurityPlugin } from "./plugins/websocket";
import { SsrfOastCanaryPlugin } from "./plugins/ssrfOast";
import { CorsExploitPocPlugin } from "./plugins/corsPoc";
import { WebCrawlerSpider, DiscoveredEndpoint } from "./spider";
import { validateSsrfTarget } from "@/lib/security/ssrfValidator";
import { ScanProfile } from "@/types";

export interface OrchestrationResult {
  targetUrl: string;
  profile: ScanProfile;
  totalDurationMs: number;
  findings: ScanFindingInput[];
  logs: string[];
  discoveredEndpoints?: DiscoveredEndpoint[];
}

export class ScanExecutionError extends Error {
  constructor(message: string, public readonly logs: string[], options?: ErrorOptions) {
    super(message, options);
    this.name = "ScanExecutionError";
  }
}

export class SecurityScanOrchestrator {
  private plugins: ISecurityScannerPlugin[] = [];

  constructor() {
    // Register default security audit plugins (Open/Closed Principle)
    this.plugins.push(new SecurityHeadersPlugin());
    this.plugins.push(new ExposureScannerPlugin());
    this.plugins.push(new OwaspTop10Plugin());
    this.plugins.push(new DnsSecurityPlugin());
    this.plugins.push(new CustomRulesScannerPlugin());
    this.plugins.push(new WebSocketSecurityPlugin());
    this.plugins.push(new SsrfOastCanaryPlugin());
    this.plugins.push(new CorsExploitPocPlugin());
  }

  /**
   * Register custom security plugins at runtime.
   */
  public registerPlugin(plugin: ISecurityScannerPlugin) {
    this.plugins.push(plugin);
  }

  /**
   * Executes security scanning suite based on selected profile.
   */
  public async runScan(
    targetUrl: string,
    profile: ScanProfile = "OWASP_TOP_10",
    mockMode = false,
    workspaceId?: string,
    signal?: AbortSignal
  ): Promise<OrchestrationResult> {
    signal?.throwIfAborted();
    const startTime = Date.now();
    const allFindings: ScanFindingInput[] = [];
    const executionLogs: string[] = [];

    executionLogs.push(`[Orchestrator] Starting ${profile} security scan against ${targetUrl} at ${new Date().toISOString()}`);

    if (!mockMode) {
      const ssrfCheck = await validateSsrfTarget(targetUrl);
      signal?.throwIfAborted();
      if (!ssrfCheck.valid) {
        const message = `SSRF Security Violation: ${ssrfCheck.error}`;
        executionLogs.push(`[Orchestrator] ${message}`);
        throw new ScanExecutionError(message, executionLogs);
      }
    }

    // Dynamic Endpoint & Form Attack Surface Discovery (Spider)
    executionLogs.push(`[Spider] Launching web crawler spider to discover internal routes & form vectors...`);
    const crawlResult = await WebCrawlerSpider.crawl(targetUrl, {
      mockMode,
      maxPages: profile === "FULL_DAST" ? 20 : 8,
      signal,
    });
    signal?.throwIfAborted();
    executionLogs.push(`[Spider] Crawl completed in ${crawlResult.durationMs}ms: Discovered ${crawlResult.totalDiscovered} endpoints and ${crawlResult.formsFound} forms.`);

    const ctx: SecurityPluginContext = {
      targetUrl,
      signal,
      workspaceId,
      timeoutMs: 6000,
      mockMode,
      endpoints: crawlResult.endpoints.map((e) => e.url),
      discoveredEndpoints: crawlResult.endpoints.map((e) => ({
        url: e.url,
        method: e.method,
        parameterNames: e.parameterNames,
        source: e.source,
      })),
    };

    // Filter plugins by scan profile
    const activePlugins = this.plugins.filter((p) => {
      if (profile === "FAST_RECON") {
        return p instanceof SecurityHeadersPlugin || p instanceof DnsSecurityPlugin;
      }
      if (profile === "SSL_AUDIT") {
        return p instanceof SecurityHeadersPlugin;
      }
      return true; // OWASP_TOP_10 and FULL_DAST run all plugins
    });

    for (const plugin of activePlugins) {
      signal?.throwIfAborted();
      executionLogs.push(`[Orchestrator] Invoking plugin: ${plugin.name}`);
      try {
        const res = await plugin.execute(ctx);
        signal?.throwIfAborted();
        allFindings.push(...res.findings);
        executionLogs.push(...res.logs);
        executionLogs.push(`[Orchestrator] ${plugin.name} completed in ${res.durationMs}ms with ${res.findings.length} findings`);
      } catch (err: unknown) {
        signal?.throwIfAborted();
        const message = `Scan incomplete: ${plugin.name} failed: ${err instanceof Error ? err.message : String(err)}`;
        executionLogs.push(`[Orchestrator] ${message}`);
        throw new ScanExecutionError(message, executionLogs, { cause: err });
      }
    }

    const totalDurationMs = Date.now() - startTime;
    executionLogs.push(`[Orchestrator] Scan finished successfully in ${totalDurationMs}ms. Total findings: ${allFindings.length}`);

    return {
      targetUrl,
      profile,
      totalDurationMs,
      findings: allFindings,
      logs: executionLogs,
      discoveredEndpoints: crawlResult.endpoints,
    };
  }
}

export const scanOrchestrator = new SecurityScanOrchestrator();
