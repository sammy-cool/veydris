/** Saved endpoints are metadata only. No delivery, DNS or authorization is implied. */
export const WEBHOOK_PAUSED_CODE = "WEBHOOK_DELIVERY_PAUSED";
export const WEBHOOK_PAUSED_MESSAGE = "Webhook delivery and retries are paused pending destination authorization and network isolation.";

export function parseWebhookEndpoint(value: string): URL | null {
  const text = value.trim();
  if (text.length > 2048 || !/^https:\/\//i.test(text) || /[\\\s]/.test(text)) return null;
  try {
    const url = new URL(text);
    if (!url.hostname || url.username || url.password || url.hash) return null;
    return url;
  } catch {
    return null;
  }
}

export function webhookProvider(hostname: string): "Slack" | "Discord" | "Custom" {
  if (hostname === "hooks.slack.com") return "Slack";
  if (hostname === "discord.com" || hostname === "discordapp.com") return "Discord";
  return "Custom";
}

/** Uses only fixed synthetic text, not workspace records or destination secrets. */
export function previewWebhookPayload(provider: ReturnType<typeof webhookProvider>) {
  const message = "Veydris sample notification — preview only; not a security finding.";
  if (provider === "Slack") return { text: message };
  if (provider === "Discord") return { content: message, allowed_mentions: { parse: [] } };
  return { event: "veydris.preview", sample: true, message };
}

export function describePausedWebhook(config: {
  url: string; enabled: boolean; notifyOnCritical: boolean; notifyOnHigh: boolean;
  lastDispatchedAt?: Date | null;
}) {
  const endpoint = parseWebhookEndpoint(config.url);
  return {
    hasUrl: Boolean(config.url),
    provider: endpoint ? webhookProvider(endpoint.hostname) : null,
    configuredEnabled: config.enabled,
    enabled: false,
    notifyOnCritical: config.notifyOnCritical,
    notifyOnHigh: config.notifyOnHigh,
    lastDispatchedAt: config.lastDispatchedAt?.toISOString() ?? null,
    deliveryAvailable: false,
    reason: WEBHOOK_PAUSED_CODE,
  };
}

export function pausedWebhookTest() {
  return { success: false, delivered: false, code: WEBHOOK_PAUSED_CODE, error: WEBHOOK_PAUSED_MESSAGE };
}

export function isWebhookPreferenceInput(input: Record<string, unknown>): boolean {
  return (input.url === undefined || typeof input.url === "string") &&
    [input.enabled, input.notifyOnCritical, input.notifyOnHigh].every(value => value === undefined || typeof value === "boolean");
}
