import { describe, expect, it, vi } from "vitest";
import { dispatchScanWebhookAlert, buildWebhookRequestBody, type WebhookPayload } from "@/lib/notifications/webhookDispatcher";
import { describePausedWebhook, previewWebhookPayload } from "@/lib/notifications/webhookPolicy";

describe("paused outbound alert integration", () => {
  it("does not transmit alerts or leak destinations in results", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    try {
      const result = await dispatchScanWebhookAlert("Private target", "https://example.test/private", [], 50, "ws_test");
      expect(result.dispatched).toBe(false);
      expect(result.message).not.toContain("Private target");
      expect(fetchSpy).not.toHaveBeenCalled();
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it("redacts existing preferences and marks sample previews", () => {
    const config = describePausedWebhook({ url: "https://hooks.slack.com/services/secret-fixture", enabled: true, notifyOnCritical: true, notifyOnHigh: false });
    expect(config).toMatchObject({ enabled: false, configuredEnabled: true, deliveryAvailable: false });
    expect(config).not.toHaveProperty("url");
    expect(previewWebhookPayload("Discord")).toHaveProperty("allowed_mentions", { parse: [] });
  });

  it("does not classify lookalike hosts as provider-specific payloads", () => {
    const payload: WebhookPayload = { event: "scan.completed", targetName: "Sample", targetUrl: "https://example.test", totalFindings: 0, criticalCount: 0, highCount: 0, newSecurityScore: 0, timestamp: "2026-01-01T00:00:00Z", findings: [] };
    expect(buildWebhookRequestBody("https://hooks.slack.com.example.test/", payload)).not.toHaveProperty("blocks");
    expect(buildWebhookRequestBody("https://discord.com.example.test/", payload)).not.toHaveProperty("embeds");
    expect(buildWebhookRequestBody("https://discord.com/api/webhooks/fixture", payload)).toHaveProperty("allowed_mentions", { parse: [] });
  });
});
