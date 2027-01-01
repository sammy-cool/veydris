type LocalSample = { status: number | string; ms: number; revision?: string };

export function completedPhase(parallel: number, ms: number) {
  return {
    parallel,
    samples: Array.from({ length: 20 }, (): LocalSample => ({ ms, status: 200 })),
  };
}

export function localReport(ms: number, day = 2) {
  return {
    format: "local-http-1",
    path: "/example-catalog",
    started: new Date(Date.UTC(2026, 0, day)).toISOString(),
    phases: [completedPhase(1, ms), completedPhase(4, ms)],
  };
}
