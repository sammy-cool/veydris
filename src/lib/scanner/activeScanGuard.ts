/** Bounded, cooperative authorization for request-originated active work. */
export const ACTIVE_SCAN_LIMITS = { intervalMs: 5_000, authorizationMs: 5_000 } as const;

export async function scanAuthorizationDecision(
  authorize: () => Promise<boolean>, signal: AbortSignal, timeoutMs: number = ACTIVE_SCAN_LIMITS.authorizationMs
): Promise<boolean> {
  signal.throwIfAborted();
  let timer: ReturnType<typeof setTimeout> | undefined;
  let cancel: () => void = () => {};
  try {
    return await Promise.race([
      Promise.resolve().then(() => { signal.throwIfAborted(); return authorize(); }),
      new Promise<false>((resolve) => {
        cancel = () => resolve(false);
        signal.addEventListener("abort", cancel, { once: true });
        timer = setTimeout(cancel, timeoutMs);
      }),
    ]);
  } catch {
    return false;
  } finally {
    clearTimeout(timer);
    signal.removeEventListener("abort", cancel);
  }
}

export function createActiveScanGuard(options: {
  authorize: () => Promise<boolean>;
  parent?: AbortSignal;
  intervalMs?: number;
  authorizationMs?: number;
}) {
  const revoked = new AbortController();
  const stopped = new AbortController();
  const signal = options.parent ? AbortSignal.any([options.parent, revoked.signal]) : revoked.signal;
  const lookupSignal = AbortSignal.any([signal, stopped.signal]);
  let pending: Promise<void> | undefined;
  let timer: ReturnType<typeof setInterval> | undefined;

  function stop() {
    clearInterval(timer);
    stopped.abort();
    signal.removeEventListener("abort", stop);
  }

  async function verify() {
    lookupSignal.throwIfAborted();
    const allowed = await scanAuthorizationDecision(options.authorize, lookupSignal, options.authorizationMs);
    lookupSignal.throwIfAborted();
    if (!allowed) revoked.abort(new Error("Active scan authorization or job scope no longer valid."));
    signal.throwIfAborted();
  }

  function check(): Promise<void> {
    if (!pending) {
      pending = verify().finally(() => { pending = undefined; });
    }
    return pending;
  }

  if (signal.aborted) stop();
  else {
    signal.addEventListener("abort", stop, { once: true });
    timer = setInterval(() => { void check().catch(() => {}); }, options.intervalMs ?? ACTIVE_SCAN_LIMITS.intervalMs);
  }
  return { signal, check, stop };
}
