import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describePausedWebhook, isWebhookPreferenceInput, parseWebhookEndpoint, pausedWebhookTest, previewWebhookPayload, webhookProvider } from "../src/lib/notifications/webhookPolicy.ts";

const source = file => readFileSync(new URL(`../${file}`, import.meta.url), "utf8");

test("endpoint metadata requires bounded HTTPS without userinfo, fragments or ambiguous syntax", () => {
  assert.equal(parseWebhookEndpoint("https://hooks.example.test/path?key=fixture")?.hostname, "hooks.example.test");
  for (const input of ["", "http://example.test", "ftp://example.test", "https://user:pass@example.test", "https://example.test/#fragment", "https://example.test/a b", "https://example.test\\path", "https://example.test/" + "x".repeat(2048)]) {
    assert.equal(parseWebhookEndpoint(input), null);
  }
});

test("provider formatting uses exact hostname matching", () => {
  assert.equal(webhookProvider("hooks.slack.com"), "Slack");
  assert.equal(webhookProvider("discord.com"), "Discord");
  assert.equal(webhookProvider("discordapp.com"), "Discord");
  for (const host of ["hooks.slack.com.example.test", "discord.com.example.test", "notdiscord.com"]) assert.equal(webhookProvider(host), "Custom");
});

test("saved preferences never imply delivery and never return the endpoint secret", () => {
  const result = describePausedWebhook({ url: "https://hooks.slack.com/services/fixture-secret", enabled: true, notifyOnCritical: true, notifyOnHigh: false });
  assert.deepEqual(result, { hasUrl: true, provider: "Slack", configuredEnabled: true, enabled: false, notifyOnCritical: true, notifyOnHigh: false, lastDispatchedAt: null, deliveryAvailable: false, reason: "WEBHOOK_DELIVERY_PAUSED" });
  assert.doesNotMatch(JSON.stringify(result), /fixture-secret/);
  const legacy = describePausedWebhook({ url: "http://legacy.example.test", enabled: true, notifyOnCritical: false, notifyOnHigh: true });
  assert.equal(legacy.hasUrl, true);
  assert.equal(legacy.provider, null);
  assert.equal(legacy.enabled, false);
});

test("partial preferences remain valid; nonboolean flags and nonstring URLs are rejected", () => {
  for (const input of [{}, { url: "", enabled: false }, { notifyOnHigh: false }]) assert.equal(isWebhookPreferenceInput(input), true);
  for (const input of [{ url: null }, { enabled: "false" }, { notifyOnHigh: 0 }, { notifyOnCritical: [] }]) assert.equal(isWebhookPreferenceInput(input), false);
});

test("payload preview uses fixed synthetic text without secret URLs or active mentions", () => {
  for (const provider of ["Slack", "Discord", "Custom"]) assert.match(JSON.stringify(previewWebhookPayload(provider)), /preview only; not a security finding/);
  assert.deepEqual(previewWebhookPayload("Discord").allowed_mentions, { parse: [] });
  assert.equal(previewWebhookPayload("Custom").sample, true);
  assert.deepEqual(pausedWebhookTest(), { success: false, delivered: false, code: "WEBHOOK_DELIVERY_PAUSED", error: "Webhook delivery and retries are paused pending destination authorization and network isolation." });
});

test("paused outbound entry points cannot send requests or enqueue new retries", () => {
  const route = source("src/app/api/webhook/test/route.ts");
  assert.match(route, /enforceRbac\(req, \["ADMIN"\]\)/);
  assert.match(route, /pausedWebhookTest\(\), \{ status: 409/);
  for (const file of ["src/app/api/webhook/test/route.ts", "src/lib/notifications/webhookDispatcher.ts", "src/lib/scheduler/cronEngine.ts"]) {
    assert.doesNotMatch(source(file), /\bfetch\s*\(|validateSsrfTarget\(|\.enqueue\(|setInterval\s*\(/);
  }
  assert.match(source("src/lib/scheduler/cronEngine.ts"), /__veydris_webhook_dlq\?\.clear\(\)/);
});

test("settings saves metadata without DNS and local preview has no delivery side effect", () => {
  const route = source("src/app/api/settings/webhook/route.ts");
  assert.match(route, /validateTargetRegistration\(trimmedUrl\)/);
  assert.doesNotMatch(route, /validateSsrfTarget|await fetch\(/);
  assert.match(route, /describePausedWebhook\(result.config\)/);
  const ui = source("src/app/dashboard/settings/page.tsx");
  assert.match(ui, /previewWebhookPayload\(provider\)/);
  assert.doesNotMatch(ui, /\/api\/webhook\/test|Send Test Ping|setWebhookUrl\(data.url\)/);
});
