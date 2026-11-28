/**
 * Autonomous Self-Sovereign Keep-Alive Heartbeat Daemon
 * 
 * Runs entirely within the Veydris server process on Render.
 * Periodically issues an outbound HTTPS ping to its own public URL (RENDER_EXTERNAL_URL),
 * traversing Render's public ingress load balancer to reset the 15-minute inactivity counter
 * completely autonomously without relying on any external 3rd-party websites or services.
 */

interface HeartbeatGlobalState {
  __veydris_heartbeat_timer: NodeJS.Timeout | null;
  __veydris_heartbeat_initial_timer: NodeJS.Timeout | null;
  __veydris_heartbeat_interval_ms: number | null;
  __veydris_heartbeat_last_ping: string | null;
  __veydris_heartbeat_last_status: number | null;
}

const heartbeatGlobal = globalThis as unknown as HeartbeatGlobalState;

export interface HeartbeatConfig {
  intervalMs?: number;
  targetUrl?: string;
}

export interface HeartbeatStatus {
  active: boolean;
  targetUrl: string | null;
  intervalMs: number;
  lastPingAt: string | null;
  lastStatusCode: number | null;
}

function stripTrailingSlashes(input: string): string {
  let s = input;
  while (s.endsWith("/")) {
    s = s.slice(0, -1);
  }
  return s;
}

/**
 * Resolves the public external URL of the Veydris instance.
 * Automatically checks Render-provided environment variables and manual overrides.
 */
export function resolvePublicExternalUrl(): string | null {
  const candidate = 
    process.env.RENDER_EXTERNAL_URL ||
    process.env.APP_URL ||
    process.env.NEXT_PUBLIC_APP_URL ||
    null;

  if (!candidate) {
    return null;
  }

  const trimmed = candidate.trim();
  if (trimmed.startsWith("http://") || trimmed.startsWith("https://")) {
    return stripTrailingSlashes(trimmed);
  }

  return stripTrailingSlashes(`https://${trimmed}`);
}

/**
 * Executes a single keep-alive ping against the external public endpoint.
 */
export async function executeHeartbeatPing(targetUrl: string): Promise<{ success: boolean; statusCode: number }> {
  const pingUrl = `${targetUrl}/api/health`;
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 15000);

  try {
    const res = await fetch(pingUrl, {
      method: "GET",
      headers: {
        "User-Agent": "Veydris-Autonomous-Heartbeat/1.0",
        "X-Veydris-Internal-Ping": "true",
      },
      signal: controller.signal,
    });

    clearTimeout(timeoutId);
    heartbeatGlobal.__veydris_heartbeat_last_ping = new Date().toISOString();
    heartbeatGlobal.__veydris_heartbeat_last_status = res.status;

    return { success: res.ok, statusCode: res.status };
  } catch (error) {
    clearTimeout(timeoutId);
    heartbeatGlobal.__veydris_heartbeat_last_ping = new Date().toISOString();
    heartbeatGlobal.__veydris_heartbeat_last_status = 0;
    console.warn(`[AutonomousHeartbeat] Ping to ${pingUrl} failed or aborted:`, error instanceof Error ? error.message : error);
    return { success: false, statusCode: 0 };
  }
}

/**
 * Starts the autonomous keep-alive daemon.
 * Default interval is 8 minutes (480,000 ms) to comfortably precede Render's 15-minute sleep threshold.
 */
export function startAutonomousHeartbeat(config: HeartbeatConfig = {}): { started: boolean; reason?: string } {
  if (heartbeatGlobal.__veydris_heartbeat_timer) {
    return { started: true, reason: "Already running" };
  }

  const targetUrl = config.targetUrl || resolvePublicExternalUrl();
  if (!targetUrl) {
    return { started: false, reason: "No public external URL detected (skipping local development)" };
  }

  const intervalMs = config.intervalMs ?? 8 * 60 * 1000; // 8 minutes default
  heartbeatGlobal.__veydris_heartbeat_interval_ms = intervalMs;

  // Execute initial async ping shortly after startup (after 10s grace period)
  const initialTimer = setTimeout(() => {
    heartbeatGlobal.__veydris_heartbeat_initial_timer = null;
    void executeHeartbeatPing(targetUrl);
  }, 10000);
  if (typeof initialTimer.unref === "function") {
    initialTimer.unref();
  }
  heartbeatGlobal.__veydris_heartbeat_initial_timer = initialTimer;

  heartbeatGlobal.__veydris_heartbeat_timer = setInterval(() => {
    void executeHeartbeatPing(targetUrl);
  }, intervalMs);

  if (typeof heartbeatGlobal.__veydris_heartbeat_timer.unref === "function") {
    heartbeatGlobal.__veydris_heartbeat_timer.unref();
  }

  console.log(`[AutonomousHeartbeat] Initialized autonomous self-keep-alive pinging ${targetUrl}/api/health every ${Math.round(intervalMs / 60000)}m.`);
  return { started: true };
}

/**
 * Stops the autonomous heartbeat daemon.
 */
export function stopAutonomousHeartbeat(): boolean {
  let stopped = false;
  if (heartbeatGlobal.__veydris_heartbeat_initial_timer) {
    clearTimeout(heartbeatGlobal.__veydris_heartbeat_initial_timer);
    heartbeatGlobal.__veydris_heartbeat_initial_timer = null;
    stopped = true;
  }
  if (heartbeatGlobal.__veydris_heartbeat_timer) {
    clearInterval(heartbeatGlobal.__veydris_heartbeat_timer);
    heartbeatGlobal.__veydris_heartbeat_timer = null;
    stopped = true;
  }
  return stopped;
}

/**
 * Returns current status of the autonomous heartbeat daemon.
 */
export function getHeartbeatStatus(): HeartbeatStatus {
  return {
    active: !!heartbeatGlobal.__veydris_heartbeat_timer,
    targetUrl: resolvePublicExternalUrl(),
    intervalMs: heartbeatGlobal.__veydris_heartbeat_interval_ms ?? 8 * 60 * 1000,
    lastPingAt: heartbeatGlobal.__veydris_heartbeat_last_ping ?? null,
    lastStatusCode: heartbeatGlobal.__veydris_heartbeat_last_status ?? null,
  };
}
