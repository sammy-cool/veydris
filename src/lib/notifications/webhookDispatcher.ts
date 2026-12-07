import { prisma } from "@/lib/db/prisma";
import { safeParseJsonObject } from "@/lib/utils";
import { validateSsrfTarget } from "@/lib/security/ssrfValidator";
import { WebhookDlqManager } from "@/lib/notifications/webhookDlq";
import { ScanFindingInput } from "@/lib/domain/ports";
import crypto from "node:crypto";

export interface WebhookPayload {
  event: "scan.completed" | "vulnerability.critical" | "vulnerability.high";
  targetName: string;
  targetUrl: string;
  totalFindings: number;
  criticalCount: number;
  highCount: number;
  newSecurityScore: number;
  timestamp: string;
  findings: Array<{
    title: string;
    severity: string;
    cvssScore: number;
    affectedUrl: string;
    cweId?: string;
  }>;
}

export function buildWebhookRequestBody(
  webhookUrl: string,
  payload: WebhookPayload
): Record<string, unknown> {
  let hostname = "";
  try {
    hostname = new URL(webhookUrl).hostname.toLowerCase();
  } catch {
    hostname = "";
  }

  const topFindingsLines =
    payload.findings.length > 0
      ? payload.findings
          .map((f) => `• [${f.severity}] ${f.title} (CVSS ${f.cvssScore.toFixed(1)})`)
          .join("\n")
      : "• No critical/high findings";

  if (hostname.includes("hooks.slack.com")) {
    return {
      text: `🚨 *[Veydris Security Alert]* ${payload.criticalCount} Critical & ${payload.highCount} High vulnerabilities detected on *${payload.targetName}* (${payload.targetUrl}). Score: ${payload.newSecurityScore}/100.`,
      blocks: [
        {
          type: "header",
          text: { type: "plain_text", text: "🚨 Veydris Security Alert", emoji: true },
        },
        {
          type: "section",
          fields: [
            { type: "mrkdwn", text: `*Target:*\n${payload.targetName}` },
            { type: "mrkdwn", text: `*Posture Score:*\n${payload.newSecurityScore}/100` },
            { type: "mrkdwn", text: `*Critical / High:*\n${payload.criticalCount} / ${payload.highCount}` },
            { type: "mrkdwn", text: `*Endpoint:*\n${payload.targetUrl}` },
          ],
        },
        {
          type: "section",
          text: { type: "mrkdwn", text: `*Top Findings:*\n${topFindingsLines}` },
        },
      ],
    };
  }

  if (hostname.includes("discord.com") || hostname.includes("discordapp.com")) {
    return {
      content: `🚨 **[Veydris Security Alert]** ${payload.criticalCount} Critical & ${payload.highCount} High findings on **${payload.targetName}**`,
      embeds: [
        {
          title: `Security Alert: ${payload.targetName}`,
          url: payload.targetUrl,
          color: payload.criticalCount > 0 ? 0xe11d48 : 0xf59e0b,
          fields: [
            { name: "Posture Score", value: `${payload.newSecurityScore}/100`, inline: true },
            { name: "Critical", value: String(payload.criticalCount), inline: true },
            { name: "High", value: String(payload.highCount), inline: true },
            { name: "Top Findings", value: topFindingsLines.slice(0, 1000) },
          ],
          timestamp: payload.timestamp,
        },
      ],
    };
  }

  return {
    text: `🚨 *[Veydris Security Alert]* ${payload.criticalCount} Critical & ${payload.highCount} High vulnerabilities detected on *${payload.targetName}* (${payload.targetUrl}). New Posture Score: ${payload.newSecurityScore}/100.`,
    content: `🚨 [Veydris Security Alert] Critical vulnerabilities detected on ${payload.targetName} (${targetUrlOrFallback(payload.targetUrl)})`,
    ...payload,
  };
}

function targetUrlOrFallback(url: string): string {
  return url || "unknown";
}

/**
 * Dispatches an automated alerting payload to configured Webhook (Slack, Discord, Custom)
 * whenever CRITICAL or HIGH severity findings are detected during scans.
 */
export async function dispatchScanWebhookAlert(
  targetName: string,
  targetUrl: string,
  findings: ScanFindingInput[],
  newSecurityScore: number,
  workspaceId = "ws_default"
): Promise<{ dispatched: boolean; message: string }> {
  try {
    const config = await prisma.webhookConfig.findFirst({
      where: { workspaceId, enabled: true },
    });

    if (!config || !config.url) {
      return { dispatched: false, message: "No active webhook endpoint configured." };
    }

    const criticalFindings = findings.filter((f) => f.severity === "CRITICAL");
    const highFindings = findings.filter((f) => f.severity === "HIGH");

    // Check if notifications are warranted
    if (
      (criticalFindings.length === 0 || !config.notifyOnCritical) &&
      (highFindings.length === 0 || !config.notifyOnHigh)
    ) {
      return { dispatched: false, message: "No matching critical/high findings for webhook alert." };
    }

    // SSRF verification
    const ssrfCheck = await validateSsrfTarget(config.url);
    if (!ssrfCheck.valid) {
      return { dispatched: false, message: `Webhook URL blocked by SSRF filter: ${ssrfCheck.error}` };
    }

    const payload: WebhookPayload = {
      event: criticalFindings.length > 0 ? "vulnerability.critical" : "vulnerability.high",
      targetName,
      targetUrl,
      totalFindings: findings.length,
      criticalCount: criticalFindings.length,
      highCount: highFindings.length,
      newSecurityScore,
      timestamp: new Date().toISOString(),
      findings: [...criticalFindings, ...highFindings].slice(0, 5).map((f) => ({
        title: f.title,
        severity: f.severity,
        cvssScore: f.cvssScore,
        affectedUrl: f.affectedUrl,
        cweId: f.cweId,
      })),
    };

    const bodyString = JSON.stringify(buildWebhookRequestBody(config.url, payload));

    // Compute HMAC-SHA256 signature only when WEBHOOK_SECRET is explicitly configured
    const signingSecret = process.env.WEBHOOK_SECRET?.trim();
    const signature = signingSecret
      ? crypto.createHmac("sha256", signingSecret).update(bodyString).digest("hex")
      : undefined;
    const timestamp = Math.floor(Date.now() / 1000).toString();

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 4000);

    let res: Response;
    try {
      res = await fetch(config.url, {
        method: "POST",
        redirect: "manual",
        signal: controller.signal,
        headers: {
          "Content-Type": "application/json",
          "User-Agent": "Veydris-Autonomous-Alerting/1.0",
          "X-Veydris-Event": payload.event,
          "X-Veydris-Timestamp": timestamp,
          ...(signature ? { "X-Veydris-Signature": `sha256=${signature}` } : {}),
        },
        body: bodyString,
      });
    } finally {
      clearTimeout(timeoutId);
    }

    if (res.ok) {
      await prisma.webhookConfig.update({
        where: { id: config.id },
        data: { lastDispatchedAt: new Date() },
      });
    } else {
      const dlqPayload = safeParseJsonObject(bodyString, {
        targetName,
        targetUrl,
        findingsCount: findings.length,
      });
      WebhookDlqManager.enqueue(config.url, dlqPayload, `HTTP ${res.status}`);
    }

    return {
      dispatched: res.ok,
      message: res.ok
        ? `Alert dispatched to ${config.url} (HTTP ${res.status})`
        : `Webhook server responded with HTTP ${res.status} (enqueued to DLQ for exponential retry)`,
    };
  } catch (err: unknown) {
    const errMessage = err instanceof Error ? err.message : "Unknown dispatch error";
    try {
      const config = await prisma.webhookConfig.findFirst({
        where: { workspaceId, enabled: true },
      });
      if (config?.url) {
        WebhookDlqManager.enqueue(config.url, { targetName, targetUrl, findingsCount: findings.length }, errMessage);
      }
    } catch {
      // DLQ persistence fallback failed
    }

    return { dispatched: false, message: `Webhook dispatch failed: ${errMessage} (enqueued to DLQ)` };
  }
}
