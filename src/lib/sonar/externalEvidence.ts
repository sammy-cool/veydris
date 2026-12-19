/** Local inspection of a subset of Sonar's documented webhook payload. No authenticity claim. */
export const MAX_SONAR_EVIDENCE_BYTES = 256 * 1024;
export const EXTERNAL_OPERATIONS = {
  sonar: { code: "SONAR_INTEGRATION_PAUSED", error: "Sonar connection, configuration changes and automatic ingestion are paused. Inspect an exported payload locally instead." },
  subdomains: { code: "SUBDOMAIN_DISCOVERY_PAUSED", error: "Network discovery is paused pending target authorization and network isolation. Register known hosts manually." },
} as const;

export function pausedExternalOperation(operation: keyof typeof EXTERNAL_OPERATIONS) {
  return { success: false, available: false, ...EXTERNAL_OPERATIONS[operation] };
}

function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("Expected a JSON object.");
  return value as Record<string, unknown>;
}

function field(value: unknown, name: string): string {
  if (typeof value !== "string" || !value.trim() || value.length > 512) throw new Error(`Invalid ${name}.`);
  return value;
}

function optionalField(value: unknown, name: string): string | null {
  return value === undefined ? null : field(value, name);
}

function statusField(value: unknown, accepted: readonly string[], name: string): string {
  const status = field(value, name);
  if (!accepted.includes(status)) throw new Error(`Unsupported ${name}.`);
  return status;
}

function condition(value: unknown) {
  const input = object(value);
  return {
    metric: field(input.metric, "condition metric"),
    status: statusField(input.status, ["OK", "ERROR", "WARN", "NO_VALUE"], "condition status"),
    value: optionalField(input.value, "condition value"),
    threshold: optionalField(input.errorThreshold, "condition threshold"),
    operator: optionalField(input.operator, "condition operator"),
  };
}

function analysisDate(value: unknown): string {
  const date = field(value, "analysis timestamp");
  if (!/^\d{4}-\d{2}-\d{2}T.*(?:Z|[+-]\d{2}:?\d{2})$/.test(date) || !Number.isFinite(Date.parse(date))) {
    throw new Error("Analysis timestamp must include a valid timezone.");
  }
  return date;
}

export function inspectSonarEvidence(text: string) {
  if (text.length > MAX_SONAR_EVIDENCE_BYTES || new TextEncoder().encode(text).byteLength > MAX_SONAR_EVIDENCE_BYTES) throw new Error("Payload exceeds 256 KiB.");
  let parsed: unknown;
  try { parsed = JSON.parse(text); } catch { throw new Error("Malformed JSON payload."); }
  const input = object(parsed);
  const project = object(input.project);
  const gate = object(input.qualityGate);
  if (!Array.isArray(gate.conditions) || gate.conditions.length > 200) throw new Error("Expected at most 200 quality gate conditions.");
  return {
    source: "user-supplied-sonar-webhook" as const,
    authenticity: "UNVERIFIED" as const,
    projectKey: field(project.key, "project key"),
    revision: optionalField(input.revision, "revision"),
    taskId: optionalField(input.taskId, "task ID"),
    taskStatus: field(input.status, "background task status"),
    analysedAt: analysisDate(input.analysedAt),
    reportedGate: statusField(gate.status, ["OK", "ERROR", "WARN", "NONE"], "quality gate status"),
    conditions: gate.conditions.map(condition),
  };
}
