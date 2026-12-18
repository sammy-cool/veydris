export function simulationLogs(logs: string[]) {
  return ["[Simulation] Sample results only. No target security assessment was performed or stored.", ...logs.map((line) => `[Simulation] ${line}`)];
}

/** Synthetic runs may record execution history, but never measured findings or posture. */
export function simulationCompletionData(durationSec: number, logs: string[]) {
  return {
    status: "SIMULATED" as const,
    findingsCount: 0,
    durationSec,
    logs: JSON.stringify(simulationLogs(logs)),
    completedAt: new Date(),
  };
}

export function scanEvidenceMode(mockMode: boolean) {
  if (typeof mockMode !== "boolean") throw new Error("Explicit scan evidence mode required.");
  return mockMode ? "SIMULATED" as const : "NETWORK_RUN" as const;
}

export function scanResultEvidence<T>(mockMode: boolean, findings: T[], score: number | null) {
  const evidenceMode = scanEvidenceMode(mockMode);
  return {
    evidenceMode,
    findings: mockMode ? [] : findings,
    sampleFindings: mockMode ? findings : [],
    newSecurityScore: mockMode ? null : score,
  };
}

export function scanOutputLogs(mockMode: boolean, logs: string[]) {
  return mockMode ? simulationLogs(logs) : logs;
}

export function labelScanStreamEvent(mockMode: boolean, data: Record<string, unknown>) {
  const message = mockMode && typeof data.message === "string" ? `[Simulation] ${data.message}` : data.message;
  return { ...data, message, evidenceMode: scanEvidenceMode(mockMode) };
}
