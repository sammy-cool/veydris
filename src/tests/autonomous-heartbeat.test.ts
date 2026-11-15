import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import {
  resolvePublicExternalUrl,
  executeHeartbeatPing,
  startAutonomousHeartbeat,
  stopAutonomousHeartbeat,
  getHeartbeatStatus,
} from "@/lib/services/autonomousHeartbeat";

describe("Autonomous Keep-Alive Heartbeat Service", () => {
  const originalEnv = { ...process.env };

  beforeEach(() => {
    vi.restoreAllMocks();
    delete process.env.RENDER_EXTERNAL_URL;
    delete process.env.APP_URL;
    delete process.env.NEXT_PUBLIC_APP_URL;
    stopAutonomousHeartbeat();
  });

  afterEach(() => {
    stopAutonomousHeartbeat();
    process.env = { ...originalEnv };
  });

  it("resolves external URL from RENDER_EXTERNAL_URL correctly", () => {
    process.env.RENDER_EXTERNAL_URL = "https://veydris.onrender.com/";
    expect(resolvePublicExternalUrl()).toBe("https://veydris.onrender.com");
  });

  it("prepends https:// when protocol is missing", () => {
    process.env.APP_URL = "veydris.onrender.com";
    expect(resolvePublicExternalUrl()).toBe("https://veydris.onrender.com");
  });

  it("returns null when no environment variable is provided", () => {
    expect(resolvePublicExternalUrl()).toBeNull();
  });

  it("executes ping successfully against health endpoint", async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
    });
    vi.stubGlobal("fetch", fetchMock);

    const result = await executeHeartbeatPing("https://veydris.onrender.com");
    expect(result.success).toBe(true);
    expect(result.statusCode).toBe(200);
    expect(fetchMock).toHaveBeenCalledWith(
      "https://veydris.onrender.com/api/health",
      expect.objectContaining({ method: "GET" })
    );

    const status = getHeartbeatStatus();
    expect(status.lastStatusCode).toBe(200);
    expect(status.lastPingAt).not.toBeNull();
  });

  it("handles fetch network failure gracefully without throwing unhandled exceptions", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("Network connection timeout")));

    const result = await executeHeartbeatPing("https://veydris.onrender.com");
    expect(result.success).toBe(false);
    expect(result.statusCode).toBe(0);

    const status = getHeartbeatStatus();
    expect(status.lastStatusCode).toBe(0);
  });

  it("starts and stops autonomous heartbeat daemon cleanly", () => {
    process.env.RENDER_EXTERNAL_URL = "https://veydris.onrender.com";

    const startResult = startAutonomousHeartbeat({ intervalMs: 60000 });
    expect(startResult.started).toBe(true);

    const statusAfterStart = getHeartbeatStatus();
    expect(statusAfterStart.active).toBe(true);
    expect(statusAfterStart.targetUrl).toBe("https://veydris.onrender.com");

    // Idempotent start call
    const secondStart = startAutonomousHeartbeat();
    expect(secondStart.started).toBe(true);
    expect(secondStart.reason).toBe("Already running");

    const stopped = stopAutonomousHeartbeat();
    expect(stopped).toBe(true);
    expect(getHeartbeatStatus().active).toBe(false);
  });

  it("skips starting when no external URL is present in local dev", () => {
    const result = startAutonomousHeartbeat();
    expect(result.started).toBe(false);
    expect(result.reason).toContain("No public external URL detected");
  });
});
