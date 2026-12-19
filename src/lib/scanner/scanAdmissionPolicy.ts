/** Containment policy until target authorization and network isolation are established. */
export function scanAdmissionError(mockMode: unknown) {
  if (typeof mockMode !== "boolean") {
    return { status: 400, body: { error: "'mockMode' must be a boolean.", code: "INVALID_SCAN_MODE" } };
  }
  if (!mockMode) {
    return {
      status: 403,
      body: {
        error: "Live network scanning is paused pending target authorization and network isolation. Explicit mockMode: true requests remain available for sample-only simulation.",
        code: "LIVE_SCAN_PAUSED",
      },
    };
  }
  return null;
}
