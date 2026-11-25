import { describe, it, expect } from "vitest";
import { POST as hotfixHandler } from "@/app/api/remediation/hotfix/route";
import { createSignedSessionToken } from "@/lib/auth/sessionToken";
import { broadcastSystemEvent, systemEventBus } from "@/lib/events/systemEventBus";
import { executeMultiThreadedBatch } from "@/lib/stress/stressWorkerPool";

describe("Categories 2.4, 5.3 & 6.1: Hotfix Generator, Event Bus & Stress Worker Pool", () => {
  it("generates valid unified git .patch and PR hotfix metadata", async () => {
    const adminToken = await createSignedSessionToken({ email: "admin@veydris.io", role: "ADMIN" });

    const req = new Request("http://localhost:3000/api/remediation/hotfix", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        cookie: `veydris_session=${adminToken}`,
      },
      body: JSON.stringify({
        vulnTitle: "Cross-Site Scripting (XSS)",
        cweId: "CWE-79",
        filePath: "src/components/Header.tsx",
        originalSnippet: "element.innerHTML = rawUserHtml;",
        remediationSnippet: "element.textContent = rawUserHtml;",
        repo: "acme/frontend",
      }),
    });

    const res = await hotfixHandler(req);
    expect(res.status).toBe(200);

    const json = await res.json();
    expect(json.success).toBe(true);
    expect(json.branchName).toContain("veydris/hotfix-cwe-79");
    expect(json.commitMessage).toContain("CWE-79");
    expect(json.patch).toContain("--- a/src/components/Header.tsx");
    expect(json.patch).toContain("+++ b/src/components/Header.tsx");
    expect(json.patch).toContain("-element.innerHTML = rawUserHtml;");
    expect(json.patch).toContain("+element.textContent = rawUserHtml;");
    expect(json.prTitle).toContain("Cross-Site Scripting");
  });

  it("broadcasts system events to listening event subscribers", async () => {
    let receivedEvent: any = null;

    const listener = (event: any) => {
      receivedEvent = event;
    };

    systemEventBus.once("system_event", listener);

    const sent = broadcastSystemEvent("TARGET_UPDATED", {
      targetId: "target-abc",
      score: 95,
    });

    expect(sent.id).toBeDefined();
    expect(sent.type).toBe("TARGET_UPDATED");
    expect(receivedEvent).toBeDefined();
    expect(receivedEvent.data.targetId).toBe("target-abc");
  });

  it("executes multi-threaded concurrency worker batch with computed percentiles", async () => {
    const metrics = await executeMultiThreadedBatch({
      targetUrl: "https://api.veydris.test/health",
      concurrency: 20,
      durationSec: 2,
      mockMode: true,
      wafEvasion: false,
    });

    expect(metrics).toBeDefined();
    expect(metrics.totalRequests).toBeGreaterThan(0);
    expect(typeof metrics.latency.p95).toBe("number");
    expect(metrics.latency.p95).toBeGreaterThan(0);
    expect(metrics.statusCodes.success2xx).toBeGreaterThan(0);
  });
});
