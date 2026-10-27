import { ISecurityScannerPlugin, SecurityPluginContext, ScanFindingInput } from "@/lib/domain/ports";
import { SecurityHeadersPlugin } from "./plugins/headers";
import { ExposureScannerPlugin } from "./plugins/exposure";
import { OwaspTop10Plugin } from "./plugins/owasp";
import { DnsSecurityPlugin } from "./plugins/dns";
import { CustomRulesScannerPlugin } from "./customRulesEngine";
import { ScanProfile } from "@/types";

export interface OrchestrationResult {
  targetUrl: string;
  profile: ScanProfile;
  totalDurationMs: number;
  findings: ScanFindingInput[];
  logs: string[];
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
  public async runScan(targetUrl: string, profile: ScanProfile = "OWASP_TOP_10", mockMode = false): Promise<OrchestrationResult> {
    const startTime = Date.now();
    const allFindings: ScanFindingInput[] = [];
    const executionLogs: string[] = [];

    executionLogs.push(`[Orchestrator] Starting ${profile} security scan against ${targetUrl} at ${new Date().toISOString()}`);

    const ctx: SecurityPluginContext = {
      targetUrl,
      timeoutMs: 6000,
      mockMode,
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
      executionLogs.push(`[Orchestrator] Invoking plugin: ${plugin.name}`);
      try {
        const res = await plugin.execute(ctx);
        allFindings.push(...res.findings);
        executionLogs.push(...res.logs);
        executionLogs.push(`[Orchestrator] ${plugin.name} completed in ${res.durationMs}ms with ${res.findings.length} findings`);
      } catch (err: unknown) {
        executionLogs.push(`[Orchestrator] Plugin error in ${plugin.name}: ${(err as Error).message}`);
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
    };
  }
}

export const scanOrchestrator = new SecurityScanOrchestrator();
