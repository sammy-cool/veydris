import type { ScanFindingInput } from "@/lib/domain/ports";
import { WEBHOOK_PAUSED_MESSAGE } from "./webhookPolicy";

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

  if (hostname === "hooks.slack.com") {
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

  if (hostname === "discord.com" || hostname === "discordapp.com") {
    return {
      allowed_mentions: { parse: [] },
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

/** Compatibility entry point: no network, storage, payload retention or retry. */
export const dispatchScanWebhookAlert: (
  targetName: string,
  targetUrl: string,
  findings: ScanFindingInput[],
  newSecurityScore: number,
  workspaceId?: string,
) => Promise<{ dispatched: boolean; message: string }> = async () => ({
  dispatched: false, message: WEBHOOK_PAUSED_MESSAGE,
});
