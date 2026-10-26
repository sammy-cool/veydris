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

export interface SecurityPluginContext {
  targetUrl: string;
  timeoutMs?: number;
  mockMode?: boolean;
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
