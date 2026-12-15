import { describe, it, expect, vi, beforeEach } from "vitest";
import { WebhookDlqManager } from "@/lib/notifications/webhookDlq";

vi.mock("node:dns/promises", async (importOriginal) => ({
  ...await importOriginal<typeof import("node:dns/promises")>(),
  lookup: vi.fn(async (hostname: string) => {
    if (hostname === "webhook.example.test") {
      return [{ address: "93.184.216.34", family: 4 }];
    }
    throw new Error(`No DNS fixture for ${hostname}`);
  }),
}));

describe("Webhook Dead Letter Queue (DLQ) Engine", () => {
  beforeEach(() => {
    // Clean DLQ
    WebhookDlqManager.purgeOldRecords(0);
  });

  it("enqueues failed webhook delivery attempts with exponential backoff timestamp", () => {
    const item = WebhookDlqManager.enqueue(
      "https://example.com/webhook",
      { event: "vulnerability_found", id: "vuln-1" },
      "Connection refused"
    );

    expect(item.id).toMatch(/^dlq-/);
    expect(item.url).toBe("https://example.com/webhook");
    expect(item.status).toBe("PENDING");
    expect(item.attempts).toBe(1);
    expect(item.maxAttempts).toBe(3);
    expect(item.nextRetryAt).toBeGreaterThan(Date.now());
    expect(item.lastError).toBe("Connection refused");
  });

  it("retrieves due items based on evaluation timestamp", () => {
    const item = WebhookDlqManager.enqueue(
      "https://example.com/webhook",
      { alert: "critical" },
      "503 Service Unavailable"
    );

    // Current time: item is not due yet
    const notDue = WebhookDlqManager.getDueItems(Date.now());
    expect(notDue.find((i) => i.id === item.id)).toBeUndefined();

    // Future time: item is now due
    const due = WebhookDlqManager.getDueItems(Date.now() + 120000);
    expect(due.find((i) => i.id === item.id)).toBeDefined();
  });

  it("dead-letters items attempting SSRF against private addresses", async () => {
    const item = WebhookDlqManager.enqueue(
      "http://127.0.0.1:8080/internal",
      { leaked: "secret" },
      "Initial error"
    );

    // Make it due immediately
    item.nextRetryAt = Date.now() - 1000;

    const result = await WebhookDlqManager.processRetries();
    expect(result.deadLettered).toBeGreaterThanOrEqual(1);
    expect(item.status).toBe("DEAD_LETTER");
    expect(item.lastError).toContain("Blocked by SSRF filter");
  });

  it("successfully processes and delivers due webhooks when endpoint responds 200", async () => {
    const item = WebhookDlqManager.enqueue(
      "https://webhook.example.test/webhook-sink",
      { test: "ok" },
      "Network hiccup"
    );
    item.nextRetryAt = Date.now() - 1000;

    // Mock global fetch for this test
    const originalFetch = global.fetch;
    global.fetch = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
    } as any);

    try {
      const result = await WebhookDlqManager.processRetries();
      expect(result.delivered).toBeGreaterThanOrEqual(1);
      expect(item.status).toBe("DELIVERED");
    } finally {
      global.fetch = originalFetch;
    }
  });

  it("exhausts max attempts and marks item as DEAD_LETTER on repeated network failures", async () => {
    const item = WebhookDlqManager.enqueue(
      "https://webhook.example.test/broken-sink",
      { test: "fail" },
      "DNS resolution failure",
      2 // max 2 attempts
    );
    item.attempts = 1;
    item.nextRetryAt = Date.now() - 1000;

    const originalFetch = global.fetch;
    global.fetch = vi.fn().mockRejectedValue(new Error("ECONNREFUSED"));

    try {
      const result = await WebhookDlqManager.processRetries();
      expect(result.deadLettered).toBeGreaterThanOrEqual(1);
      expect(item.status).toBe("DEAD_LETTER");
      expect(item.attempts).toBe(2);
    } finally {
      global.fetch = originalFetch;
    }
  });

  it("computes accurate DLQ queue stats and purges expired records", () => {
    const statsBefore = WebhookDlqManager.getStats();
    expect(statsBefore.total).toBeGreaterThanOrEqual(0);

    const item = WebhookDlqManager.enqueue(
      "https://example.com/test",
      { msg: "purge_me" },
      "err"
    );
    item.status = "DELIVERED";
    item.createdAt = Date.now() - 100000; // in the past

    const purged = WebhookDlqManager.purgeOldRecords(50000);
    expect(purged).toBeGreaterThanOrEqual(1);
  });
});
