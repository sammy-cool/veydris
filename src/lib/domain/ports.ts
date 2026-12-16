import { Severity } from "@/types";

export interface ScanFindingInput {
  title: string;
  severity: Severity;
  cveId?: string;
  cweId?: string;
  cvssScore: number;
  affectedUrl: string;
  httpMethod: string;
  parameter?: string;
  description: string;
  proofOfConcept?: string;
  remediation?: string;
}

export interface DiscoveredEndpointContext {
  url: string;
  method?: string;
  parameterNames?: string[];
  source?: "anchor" | "form" | "script" | "meta";
}

export interface SecurityPluginContext {
  targetUrl: string;
  signal?: AbortSignal;
  workspaceId?: string;
  timeoutMs?: number;
  mockMode?: boolean;
  endpoints?: string[];
  discoveredEndpoints?: DiscoveredEndpointContext[];
}

export interface SecurityPluginExecutionResult {
  pluginName: string;
  durationMs: number;
  findings: ScanFindingInput[];
  logs: string[];
}

/**
 * Open/Closed Principle: All security audit checks implement this interface.
 */
export interface ISecurityScannerPlugin {
  name: string;
  description: string;
  execute(ctx: SecurityPluginContext): Promise<SecurityPluginExecutionResult>;
}
