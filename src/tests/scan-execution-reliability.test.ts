import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const principal = { authenticated: true, workspaceId: "ws_scan_test", source: "internal_session", userId: "user_scan_test", userEmail: "scan@example.test", userRole: "OPERATOR" };

const mocks = vi.hoisted(() => ({
  createScanJobRecord: vi.fn(),
  checkRateLimit: vi.fn(),
  claimQueuedScan: vi.fn(),
  isRunningScanInScope: vi.fn(),
  failActiveScan: vi.fn(),
  validateRequestAuth: vi.fn(),
  persistScanCompletion: vi.fn(),
  resolveOrCreateScanTarget: vi.fn(),
  findTargetById: vi.fn(),
  validateSsrfTarget: vi.fn(),
  safeScannerFetch: vi.fn(),
  webhook: vi.fn(),
}));

vi.mock("@/lib/db/prisma", () => ({ prisma: {} }));
vi.mock("@/lib/auth/rbac", () => ({
  enforceRbac: vi.fn(async () => ({ allowed: true, auth: principal })),
}));
vi.mock("@/lib/auth/apiKeyValidator", () => ({ validateRequestAuth: mocks.validateRequestAuth }));
vi.mock("@/config/env", () => ({ getEnv: () => ({ MAX_CONCURRENT_SCANS: 1 }) }));
vi.mock("@/lib/security/rateLimiter", () => ({
  checkRateLimit: mocks.checkRateLimit,
  getClientIp: () => "127.0.0.1",
}));
vi.mock("@/lib/security/ssrfValidator", () => ({ validateSsrfTarget: mocks.validateSsrfTarget }));
vi.mock("@/lib/scanner/safeFetch", () => ({ safeScannerFetch: mocks.safeScannerFetch, readBoundedText: vi.fn() }));
vi.mock("@/lib/scanner/tlsInspector", () => ({ inspectTargetTlsAndHealth: vi.fn().mockResolvedValue({ sslStatus: "Valid" }) }));
vi.mock("@/lib/events/systemEventBus", () => ({ broadcastSystemEvent: vi.fn() }));
vi.mock("@/lib/notifications/webhookDispatcher", () => ({ dispatchScanWebhookAlert: mocks.webhook }));
vi.mock("@/lib/repositories/targetRepository", () => ({ findTargetById: mocks.findTargetById }));
vi.mock("@/lib/repositories/scanRepository", () => ({
  createScanJobRecord: mocks.createScanJobRecord,
  claimQueuedScan: mocks.claimQueuedScan,
  isRunningScanInScope: mocks.isRunningScanInScope,
  failActiveScan: mocks.failActiveScan,
  persistScanCompletion: mocks.persistScanCompletion,
  resolveOrCreateScanTarget: mocks.resolveOrCreateScanTarget,
  queryScans: vi.fn(),
}));

import { POST as postScan } from "@/app/api/scans/route";
import { POST as postStreamScan } from "@/app/api/scans/stream/route";
import { SecurityScanOrchestrator } from "@/lib/scanner/orchestrator";
import { WebCrawlerSpider } from "@/lib/scanner/spider";
import { SecurityHeadersPlugin } from "@/lib/scanner/plugins/headers";
import { DnsSecurityPlugin } from "@/lib/scanner/plugins/dns";
import { ExposureScannerPlugin } from "@/lib/scanner/plugins/exposure";
import { OwaspTop10Plugin } from "@/lib/scanner/plugins/owasp";
import { WebSocketSecurityPlugin } from "@/lib/scanner/plugins/websocket";
import { SsrfOastCanaryPlugin } from "@/lib/scanner/plugins/ssrfOast";
import { CorsExploitPocPlugin } from "@/lib/scanner/plugins/corsPoc";
import { CustomRulesScannerPlugin } from "@/lib/scanner/customRulesEngine";
import { acquireScanSlotWithWait, getScanQueueState, releaseScanSlot, resetScanQueueStateForTests } from "@/lib/scanner/scanQueueManager";

const target = {
  id: "target_scan_test", name: "Synthetic fixture", url: "https://scan.example.test",
  workspaceId: "ws_scan_test", sslStatus: "Valid",
};
const emptyPluginResult = { pluginName: "Fixture plugin", durationMs: 1, findings: [], logs: [] };
const crawlResult = {
  targetUrl: target.url, baseOrigin: target.url, durationMs: 1, totalDiscovered: 1, formsFound: 0,
  endpoints: [{ url: target.url, method: "GET" as const, source: "anchor" as const, parameterNames: [], statusCode: 200 }],
};
type TestJob = { id: string; targetId: string; profile: string; status: string; startedAt: Date | null; completedAt: Date | null };
const jobs = new Map<string, TestJob>();

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((done) => { resolve = done; });
  return { promise, resolve };
}

function scanRequest(path = "/api/scans?wait=true", body: Record<string, unknown> = {}, signal?: AbortSignal) {
  return new Request(`http://localhost${path}`, {
    method: "POST", headers: { "Content-Type": "application/json" }, signal,
    body: JSON.stringify({ targetId: target.id, profile: "FAST_RECON", mockMode: true, ...body }),
  });
}

describe("Scan execution reliability", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    vi.clearAllMocks();
    mocks.checkRateLimit.mockReset().mockReturnValue({ allowed: true });
    resetScanQueueStateForTests();
    jobs.clear();
    mocks.validateSsrfTarget.mockReset().mockResolvedValue({ valid: true });
    mocks.safeScannerFetch.mockReset();
    mocks.webhook.mockResolvedValue(undefined);
    mocks.findTargetById.mockResolvedValue(target);
    mocks.resolveOrCreateScanTarget.mockResolvedValue(target);
    mocks.createScanJobRecord.mockImplementation(async (targetId, profile, status = "RUNNING") => {
      const job = { id: `scan_${jobs.size + 1}`, targetId, profile, status, startedAt: status === "RUNNING" ? new Date() : null, completedAt: null };
      jobs.set(job.id, job);
      return job;
    });
    mocks.validateRequestAuth.mockReset().mockResolvedValue(principal);
    mocks.claimQueuedScan.mockReset().mockImplementation(async (scope) => {
      const job = jobs.get(scope.scanJobId);
      if (!job || job.status !== "QUEUED" || job.targetId !== scope.targetId || job.profile !== scope.profile) return false;
      Object.assign(job, { status: "RUNNING", startedAt: new Date() });
      return true;
    });
    mocks.isRunningScanInScope.mockReset().mockImplementation(async (scope) => jobs.get(scope.scanJobId)?.status === "RUNNING");
    mocks.failActiveScan.mockReset().mockImplementation(async (scope, claimed) => {
      const job = jobs.get(scope.scanJobId);
      if (!job || job.status !== (claimed ? "RUNNING" : "QUEUED")) return false;
      Object.assign(job, { status: "FAILED", completedAt: new Date() });
      return true;
    });
    mocks.persistScanCompletion.mockImplementation(async ({ scanJobId, findings, durationSec, mockMode }) => {
      const job = jobs.get(scanJobId)!;
      job.status = mockMode ? "SIMULATED" : "COMPLETED";
      job.completedAt = new Date();
      return { updatedScan: { ...job, target, findingsCount: mockMode ? 0 : findings.length, durationSec, logs: "[]" }, newScore: mockMode ? null : 100 };
    });
    vi.spyOn(WebCrawlerSpider, "crawl").mockResolvedValue(crawlResult);
    for (const Plugin of [SecurityHeadersPlugin, DnsSecurityPlugin, ExposureScannerPlugin, OwaspTop10Plugin, WebSocketSecurityPlugin, SsrfOastCanaryPlugin, CorsExploitPocPlugin, CustomRulesScannerPlugin]) {
      vi.spyOn(Plugin.prototype, "execute").mockResolvedValue(emptyPluginResult);
    }
  });

  afterEach(() => {
    resetScanQueueStateForTests();
    vi.restoreAllMocks();
  });

  it.each([
    [{ mockMode: "true" }, 400, "'mockMode' must be a boolean."],
    [{ targetId: "", targetUrl: "" }, 400, "Valid targetId or targetUrl is required"],
    [{ targetId: "missing-fixture" }, 404, "Target not found"],
  ] as const)("rejects invalid stream admission without creating a record (%j)", async (body, status, message) => {
    mocks.findTargetById.mockResolvedValueOnce(null);
    try {
      const response = await postStreamScan(scanRequest("/api/scans/stream", body));
      expect(response.status).toBe(status);
      expect(await response.json()).toMatchObject({ error: message });
      expect(mocks.createScanJobRecord).not.toHaveBeenCalled();
      expect(mocks.validateSsrfTarget).not.toHaveBeenCalled();
      expect(mocks.safeScannerFetch).not.toHaveBeenCalled();
    } finally {
      mocks.findTargetById.mockReset();
    }
  });

  it("returns Retry-After before looking up a target when stream admission is rate limited", async () => {
    mocks.checkRateLimit.mockReturnValueOnce({ allowed: false, resetSeconds: 23 });
    const response = await postStreamScan(scanRequest("/api/scans/stream"));
    expect(response.status).toBe(429);
    expect(response.headers.get("retry-after")).toBe("23");
    expect(await response.json()).toMatchObject({ error: expect.stringContaining("23s") });
    expect(mocks.findTargetById).not.toHaveBeenCalled();
    expect(mocks.createScanJobRecord).not.toHaveBeenCalled();
  });

  it("does not look up or create a target when the admission request is already canceled", async () => {
    const controller = new AbortController();
    controller.abort();
    const response = await postStreamScan(scanRequest("/api/scans/stream", {}, controller.signal));
    expect(response.status).toBe(499);
    expect(await response.json()).toEqual({ error: "Scan request aborted" });
    expect(mocks.findTargetById).not.toHaveBeenCalled();
    expect(mocks.createScanJobRecord).not.toHaveBeenCalled();
    expect(mocks.safeScannerFetch).not.toHaveBeenCalled();
  });

  it("reports an unavailable target lookup without creating stream records", async () => {
    mocks.findTargetById.mockRejectedValueOnce(new Error("Fixture disconnected"));
    const response = await postStreamScan(scanRequest("/api/scans/stream"));
    expect(response.status).toBe(500);
    expect(await response.json()).toEqual({ error: "Failed to initiate stream" });
    expect(mocks.createScanJobRecord).not.toHaveBeenCalled();
    expect(mocks.safeScannerFetch).not.toHaveBeenCalled();
  });

  it("records QUEUED before enqueue, then RUNNING when the worker acquires capacity", async () => {
    await acquireScanSlotWithWait("occupied");
    const header = deferred<typeof emptyPluginResult>();
    vi.mocked(SecurityHeadersPlugin.prototype.execute).mockReturnValueOnce(header.promise);

    const response = await postScan(scanRequest("/api/scans?wait=false"));
    expect(response.status).toBe(202);
    const accepted = await response.json();
    expect(accepted.status).toBe("QUEUED");
    expect(mocks.createScanJobRecord).toHaveBeenCalledWith(target.id, "FAST_RECON", "QUEUED");
    expect(jobs.get(accepted.id)?.startedAt).toBeNull();

    releaseScanSlot("occupied");
    await vi.waitFor(() => expect(jobs.get(accepted.id)?.status).toBe("RUNNING"));
    expect(jobs.get(accepted.id)?.startedAt).toBeInstanceOf(Date);
    header.resolve(emptyPluginResult);
    await vi.waitFor(() => expect(jobs.get(accepted.id)?.status).toBe("SIMULATED"));
    expect(mocks.claimQueuedScan).toHaveBeenCalledOnce();
    await vi.waitFor(() => expect(getScanQueueState().activeCount).toBe(0));
  });

  it("rejects live or omitted scan mode before target lookup, DNS, job creation or worker execution", async () => {
    for (const [route, path] of [[postScan, "/api/scans?wait=true"], [postScan, "/api/scans?wait=false"], [postStreamScan, "/api/scans/stream"]] as const) {
      for (const mode of [false, undefined]) {
        const response = await route(scanRequest(path, { mockMode: mode }));
        expect(response.status).toBe(403);
        expect((await response.json()).code).toBe("LIVE_SCAN_PAUSED");
      }
    }
    expect(mocks.findTargetById).not.toHaveBeenCalled();
    expect(mocks.resolveOrCreateScanTarget).not.toHaveBeenCalled();
    expect(mocks.validateSsrfTarget).not.toHaveBeenCalled();
    expect(mocks.createScanJobRecord).not.toHaveBeenCalled();
    expect(mocks.persistScanCompletion).not.toHaveBeenCalled();
    expect(WebCrawlerSpider.crawl).not.toHaveBeenCalled();
    expect(getScanQueueState().activeCount).toBe(0);
  });

  it("retains execution-time destination denial in the isolated orchestrator regression", async () => {
    mocks.validateSsrfTarget.mockResolvedValueOnce({ valid: false, error: "Private destination" });
    await expect(new SecurityScanOrchestrator().runScan(target.url, "FAST_RECON", false)).rejects.toThrow("SSRF Security Violation");
    expect(WebCrawlerSpider.crawl).not.toHaveBeenCalled();
  });

  it("preserves a fast worker completion after asynchronous acceptance", async () => {
    await acquireScanSlotWithWait("occupied");
    const response = await postScan(scanRequest("/api/scans?wait=false"));
    const { id, status } = await response.json();
    expect(status).toBe("QUEUED");
    releaseScanSlot("occupied");
    await vi.waitFor(() => expect(getScanQueueState().activeCount).toBe(0));
    expect(jobs.get(id)?.status).toBe("SIMULATED");
    expect(mocks.failActiveScan).not.toHaveBeenCalled();
  });

  it("rejects revoked credentials at the queued worker boundary without running probes", async () => {
    await acquireScanSlotWithWait("occupied");
    const response = await postScan(scanRequest("/api/scans?wait=false"));
    const { id } = await response.json();
    mocks.validateRequestAuth.mockResolvedValue({ ...principal, authenticated: false });
    releaseScanSlot("occupied");
    await vi.waitFor(() => expect(getScanQueueState().activeCount).toBe(0));
    expect(jobs.get(id)?.status).toBe("FAILED");
    expect(mocks.claimQueuedScan).not.toHaveBeenCalled();
    expect(WebCrawlerSpider.crawl).not.toHaveBeenCalled();
    expect(mocks.persistScanCompletion).not.toHaveBeenCalled();
  });

  it("does not restart or overwrite an already finalized queued job", async () => {
    await acquireScanSlotWithWait("occupied");
    const response = await postScan(scanRequest("/api/scans?wait=false"));
    const { id } = await response.json();
    jobs.get(id)!.status = "COMPLETED";
    releaseScanSlot("occupied");
    await vi.waitFor(() => expect(getScanQueueState().activeCount).toBe(0));
    expect(jobs.get(id)?.status).toBe("COMPLETED");
    expect(WebCrawlerSpider.crawl).not.toHaveBeenCalled();
  });

  it("labels simulation results and never dispatches scan webhooks in either request mode", async () => {
    const response = await postScan(scanRequest());
    expect(response.status).toBe(201);
    expect(await response.json()).toMatchObject({ status: "SIMULATED", evidenceMode: "SIMULATED", findings: [], newSecurityScore: null });
    const stream = await postStreamScan(scanRequest("/api/scans/stream"));
    const messages = await stream.text();
    expect(messages).toContain('"status":"SIMULATED"');
    expect(messages).toContain('"evidenceMode":"SIMULATED"');
    expect(messages).toContain('"newSecurityScore":null');
    expect(mocks.persistScanCompletion).toHaveBeenCalledWith(expect.objectContaining({ mockMode: true }));
    expect(mocks.webhook).not.toHaveBeenCalled();
  });

  it("does not start streamed probes when the worker credential changes workspace", async () => {
    mocks.validateRequestAuth.mockResolvedValue({ ...principal, workspaceId: "other-workspace" });
    const response = await postStreamScan(scanRequest("/api/scans/stream"));
    const messages = await response.text();
    expect(messages).toContain('"type":"ERROR"');
    expect(messages).not.toContain('"type":"START"');
    expect(jobs.get("scan_1")?.status).toBe("FAILED");
    expect(WebCrawlerSpider.crawl).not.toHaveBeenCalled();
    expect(getScanQueueState().activeCount).toBe(0);
  });

  it("rejects an unreachable header audit instead of treating zero observations as a clean scan", async () => {
    vi.mocked(SecurityHeadersPlugin.prototype.execute).mockRestore();
    mocks.safeScannerFetch.mockRejectedValue(new Error("Connection timed out"));
    await expect(new SecurityScanOrchestrator().runScan(target.url, "SSL_AUDIT", false)).rejects.toThrow(/header|unreachable/i);
  });

  it("fails the scan when a required plugin throws, without a completed result or webhook", async () => {
    vi.mocked(DnsSecurityPlugin.prototype.execute).mockRejectedValueOnce(new Error("Resolver unavailable"));
    const response = await postScan(scanRequest());
    expect(response.status).toBe(500);
    expect(jobs.get("scan_1")?.status).toBe("FAILED");
    expect(mocks.persistScanCompletion).not.toHaveBeenCalled();
    expect(mocks.webhook).not.toHaveBeenCalled();
    expect(getScanQueueState().activeCount).toBe(0);
  });

  it("emits ERROR without COMPLETE when a streamed plugin fails", async () => {
    vi.mocked(DnsSecurityPlugin.prototype.execute).mockRejectedValueOnce(new Error("Resolver unavailable"));
    const response = await postStreamScan(scanRequest("/api/scans/stream"));
    const messages = await response.text();
    expect(messages).toContain('"type":"ERROR"');
    expect(messages).toContain("Resolver unavailable");
    expect(messages).not.toContain('"type":"COMPLETE"');
    expect(jobs.get("scan_1")?.status).toBe("FAILED");
    expect(mocks.persistScanCompletion).not.toHaveBeenCalled();
    expect(getScanQueueState().activeCount).toBe(0);
  });

  it("stops subsequent stream steps and completion persistence after reader cancellation", async () => {
    const crawl = deferred<typeof crawlResult>();
    vi.mocked(WebCrawlerSpider.crawl).mockReturnValueOnce(crawl.promise);
    const response = await postStreamScan(scanRequest("/api/scans/stream"));
    await vi.waitFor(() => expect(WebCrawlerSpider.crawl).toHaveBeenCalledOnce());
    await response.body!.cancel();
    crawl.resolve(crawlResult);
    await vi.waitFor(() => expect(getScanQueueState().activeCount).toBe(0));
    expect(jobs.get("scan_1")?.status).toBe("FAILED");
    expect(SecurityHeadersPlugin.prototype.execute).not.toHaveBeenCalled();
    expect(mocks.persistScanCompletion).not.toHaveBeenCalled();
  });

  it("rejects revoked credentials before persisting a running scan", async () => {
    const crawl = deferred<typeof crawlResult>();
    vi.mocked(WebCrawlerSpider.crawl).mockReturnValueOnce(crawl.promise);
    const responsePromise = postScan(scanRequest());
    await vi.waitFor(() => expect(WebCrawlerSpider.crawl).toHaveBeenCalledOnce());
    mocks.validateRequestAuth.mockResolvedValue({ ...principal, authenticated: false });
    crawl.resolve(crawlResult);
    const response = await responsePromise;
    expect(response.status).toBe(500);
    expect(jobs.get("scan_1")?.status).toBe("FAILED");
    expect(mocks.persistScanCompletion).not.toHaveBeenCalled();
    expect(mocks.webhook).not.toHaveBeenCalled();
  });

  it("does not disclose a completed result or send a webhook after revocation during persistence", async () => {
    mocks.persistScanCompletion.mockImplementationOnce(async ({ scanJobId, findings, durationSec }) => {
      const job = jobs.get(scanJobId)!;
      job.status = "SIMULATED";
      mocks.validateRequestAuth.mockResolvedValue({ ...principal, authenticated: false });
      return { updatedScan: { ...job, target, findingsCount: findings.length, durationSec }, newScore: null };
    });
    const response = await postScan(scanRequest(undefined, { mockMode: true }));
    expect(response.status).toBe(500);
    expect(jobs.get("scan_1")?.status).toBe("SIMULATED");
    expect(mocks.webhook).not.toHaveBeenCalled();
  });

  it("discards the progress stream when active authorization is denied", async () => {
    const crawl = deferred<typeof crawlResult>();
    vi.mocked(WebCrawlerSpider.crawl).mockReturnValueOnce(crawl.promise);
    const response = await postStreamScan(scanRequest("/api/scans/stream"));
    await vi.waitFor(() => expect(WebCrawlerSpider.crawl).toHaveBeenCalledOnce());
    mocks.validateRequestAuth.mockResolvedValue({ ...principal, authenticated: false });
    crawl.resolve(crawlResult);
    await expect(response.text()).rejects.toThrow("Scan progress stream closed");
    await vi.waitFor(() => expect(getScanQueueState().activeCount).toBe(0));
    expect(jobs.get("scan_1")?.status).toBe("FAILED");
    expect(SecurityHeadersPlugin.prototype.execute).not.toHaveBeenCalled();
    expect(mocks.persistScanCompletion).not.toHaveBeenCalled();
  });

  it("does not persist a wait-mode scan after the requesting client aborts", async () => {
    const crawl = deferred<typeof crawlResult>();
    vi.mocked(WebCrawlerSpider.crawl).mockReturnValueOnce(crawl.promise);
    const controller = new AbortController();
    const responsePromise = postScan(scanRequest(undefined, {}, controller.signal));
    await vi.waitFor(() => expect(WebCrawlerSpider.crawl).toHaveBeenCalledOnce());
    controller.abort();
    crawl.resolve(crawlResult);
    const response = await responsePromise;
    expect(response.status).toBe(499);
    expect(jobs.get("scan_1")?.status).toBe("FAILED");
    expect(mocks.persistScanCompletion).not.toHaveBeenCalled();
    expect(getScanQueueState().activeCount).toBe(0);
  });
});
