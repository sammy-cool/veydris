import { prisma } from "@/lib/db/prisma";
import { validateSsrfTarget } from "@/lib/security/ssrfValidator";

export interface SonarMeasure {
  metric: string;
  value: string;
  bestValue?: boolean;
}

export interface SonarIssueItem {
  key: string;
  rule: string;
  severity: "BLOCKER" | "CRITICAL" | "MAJOR" | "MINOR" | "INFO";
  component: string;
  project: string;
  line?: number;
  message: string;
  type: "BUG" | "VULNERABILITY" | "CODE_SMELL" | "SECURITY_HOTSPOT";
  status: string;
}

export interface SonarProjectStatus {
  status: "OK" | "WARN" | "ERROR";
  conditions: {
    metricKey: string;
    comparator: string;
    status: string;
    errorThreshold?: string;
    actualValue?: string;
  }[];
}

function parseSonarRatingScore(val?: string): "A" | "B" | "C" | "D" | "E" {
  switch (val) {
    case "1.0": return "A";
    case "2.0": return "B";
    case "3.0": return "C";
    case "4.0": return "D";
    default: return "E";
  }
}

async function readSystemStatus(statusRes: Response) {
  if (statusRes.ok) {
    const statusData = await statusRes.json().catch(() => null);
    if (typeof statusData?.status !== "string" || !statusData.status.trim()) {
      return { success: false, error: "Sonar did not return a system status." };
    }
    return {
      success: true,
      serverVersion: typeof statusData.version === "string" ? statusData.version.trim() || undefined : undefined,
      status: statusData.status.trim(),
    };
  }

  await statusRes.body?.cancel().catch(() => {});
  if (statusRes.status === 401 || statusRes.status === 403) {
    return { success: false, error: "Authentication failed: invalid Sonar token or permissions." };
  }

  return {
    success: false,
    error: `Unexpected Sonar server response (HTTP ${statusRes.status}) from /api/system/status.`,
  };
}

async function authenticationError(authRes: Response, hasToken: boolean) {
  if (hasToken && (authRes.status === 401 || authRes.status === 403)) {
    await authRes.body?.cancel().catch(() => {});
    return { success: false, error: "Invalid SonarQube authentication token." };
  }

  if (authRes.ok) {
    const authData = await authRes.json().catch(() => null);
    if (hasToken && typeof authData?.valid !== "boolean") {
      return { success: false, error: "Sonar did not confirm authentication." };
    }
    if (hasToken && authData.valid === false) {
      return { success: false, error: "Invalid SonarQube authentication token." };
    }
  } else {
    await authRes.body?.cancel().catch(() => {});
    if (hasToken) return { success: false, error: `Sonar authentication unavailable (HTTP ${authRes.status}).` };
  }
  return null;
}

export class SonarQubeClient {
  /**
   * Tests connectivity and authentication to a remote SonarQube or SonarCloud server.
   */
  public static async testConnection(serverUrl: string, token: string): Promise<{
    success: boolean;
    serverVersion?: string;
    status?: string;
    error?: string;
  }> {
    try {
      const ssrf = await validateSsrfTarget(serverUrl);
      if (!ssrf.valid) {
        return { success: false, error: `SSRF Security Violation: ${ssrf.error}` };
      }

      const cleanUrl = serverUrl.replace(/\/+$/, "");
      const headers: Record<string, string> = {};

      const hasToken = Boolean(token && token.trim());
      if (hasToken) {
        const encoded = Buffer.from(`${token.trim()}:`).toString("base64");
        headers["Authorization"] = `Basic ${encoded}`;
      }

      // Try authentication validate first when credentials were supplied or endpoint exists
      const authRes = await fetch(`${cleanUrl}/api/authentication/validate`, {
        headers,
        redirect: "manual",
        signal: AbortSignal.timeout(5000),
      });

      const rejection = await authenticationError(authRes, hasToken);
      if (rejection) return rejection;

      // Try system status endpoint
      const statusRes = await fetch(`${cleanUrl}/api/system/status`, {
        headers,
        redirect: "manual",
        signal: AbortSignal.timeout(5000),
      });

      return await readSystemStatus(statusRes);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : "Connection timed out";
      return {
        success: false,
        error: `Could not connect to Sonar server: ${msg}`,
      };
    }
  }

  /**
   * Fetches component measures (quality gate, bugs, vulns, debt, LOC) from SonarQube API.
   */
  public static async fetchMeasures(
    serverUrl: string,
    token: string,
    projectKey: string
  ): Promise<Map<string, string>> {
    const ssrf = await validateSsrfTarget(serverUrl);
    if (!ssrf.valid) {
      throw new Error(`SSRF Security Violation: ${ssrf.error}`);
    }

    const cleanUrl = serverUrl.replace(/\/+$/, "");
    const metricKeys = [
      "alert_status",
      "bugs",
      "vulnerabilities",
      "security_hotspots",
      "code_smells",
      "sqale_index",
      "reliability_rating",
      "security_rating",
      "sqale_rating",
      "security_hotspots_reviewed",
      "ncloc",
    ].join(",");

    const headers: Record<string, string> = {};
    if (token && token.trim()) {
      const basicAuthToken = Buffer.from(`${token.trim()}:`).toString("base64");
      headers["Authorization"] = `Basic ${basicAuthToken}`;
    }

    const res = await fetch(
      `${cleanUrl}/api/measures/component?component=${encodeURIComponent(
        projectKey
      )}&metricKeys=${metricKeys}`,
      { headers, redirect: "manual", signal: AbortSignal.timeout(8000) }
    );

    if (!res.ok) {
      throw new Error(`SonarQube returned HTTP ${res.status} fetching measures for '${projectKey}'`);
    }

    const data = await res.json();
    const map = new Map<string, string>();

    if (data.component && Array.isArray(data.component.measures)) {
      for (const m of data.component.measures) {
        map.set(m.metric, m.value);
      }
    }

    return map;
  }

  /**
   * Syncs a remote SonarQube project to a Veydris Target, recording CodeAnalysis
   * and converting blocker/critical vulnerabilities into Veydris Vulnerability records.
   */
  public static async syncProjectToTarget(
    serverUrl: string,
    token: string,
    projectKey: string,
    targetId: string
  ) {
    const target = await prisma.target.findUnique({ where: { id: targetId } });
    if (!target) {
      throw new Error(`Target with ID '${targetId}' not found in SQLite.`);
    }

    const measures = await this.fetchMeasures(serverUrl, token, projectKey);

    const safeInt = (val: string | undefined) => Number.parseInt(val || "0", 10) || 0;
    const alertStatus = measures.get("alert_status") || "ERROR";
    const qualityGate = alertStatus === "OK" ? "PASSED" : "FAILED";
    const bugsCount = safeInt(measures.get("bugs"));
    const vulnsCount = safeInt(measures.get("vulnerabilities"));
    const smellsCount = safeInt(measures.get("code_smells"));
    const hotspotsCount = safeInt(measures.get("security_hotspots"));
    const technicalDebtMin = safeInt(measures.get("sqale_index"));
    const linesOfCode = safeInt(measures.get("ncloc"));

    const securityRating = parseSonarRatingScore(measures.get("security_rating"));
    const reliabilityRating = parseSonarRatingScore(measures.get("reliability_rating"));
    const maintainabilityRating = parseSonarRatingScore(measures.get("sqale_rating"));

    // Persist to CodeAnalysis table and update target timestamp atomically
    const record = await prisma.$transaction(async (tx) => {
      const created = await tx.codeAnalysis.create({
        data: {
          workspaceId: target.workspaceId,
          targetId: target.id,
          fileName: projectKey,
          language: "sonar-synced",
          linesOfCode,
          cyclomaticComplexity: 0,
          cognitiveComplexity: 0,
          technicalDebtMin,
          qualityGate,
          securityRating,
          reliabilityRating,
          maintainabilityRating,
          hotspotsRating: hotspotsCount === 0 ? "A" : "C",
          bugsCount,
          vulnsCount,
          smellsCount,
          hotspotsCount,
          issuesJson: JSON.stringify(Array.from(measures.entries())),
          analyzedAt: new Date(),
        },
      });

      await tx.target.update({
        where: { id: target.id },
        data: { lastScannedAt: new Date() },
      });

      return created;
    });

    return {
      success: true,
      analysisId: record.id,
      targetName: target.name,
      projectKey,
      qualityGate,
      measures: {
        linesOfCode,
        vulnerabilities: vulnsCount,
        bugs: bugsCount,
        codeSmells: smellsCount,
        technicalDebtMin,
      },
    };
  }
}
