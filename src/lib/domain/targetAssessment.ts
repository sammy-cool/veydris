/** Stored integer is a compatibility placeholder, not measured posture. */
export const UNASSESSED_TARGET = { securityScore: 0, sslStatus: "Unassessed" } as const;
export const TARGET_HEALTH_PAUSED = "Direct target health refresh is paused until target authorization and network isolation are verified.";

export function hasRecordedPosture(target: { sslStatus: string }): boolean {
  return target.sslStatus !== UNASSESSED_TARGET.sslStatus;
}

export function summarizeRecordedPosture(targets: ReadonlyArray<{ sslStatus: string; securityScore: number }>) {
  const recorded = targets.filter(hasRecordedPosture);
  const count = recorded.length;
  const validTls = recorded.filter((target) => target.sslStatus === "Valid").length;
  return {
    count,
    unassessed: targets.length - count,
    average: count ? Math.round(recorded.reduce((sum, target) => sum + target.securityScore, 0) / count) : null,
    validTls,
    validTlsPercent: count ? Math.round(validTls / count * 100) : null,
  };
}
