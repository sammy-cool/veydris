import { prisma } from "@/lib/db/prisma";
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

/**
 * Dispatches an automated alerting payload to configured Webhook (Slack, Discord, Custom)
 * whenever CRITICAL or HIGH severity findings are detected during scans.
 */
export async function dispatchScanWebhookAlert(
  targetName: string,
  targetUrl: string,
  findings: ScanFindingInput[],
  newSecurityScore: number
): Promise<{ dispatched: boolean; message: string }> {
  try {
    const config = await prisma.webhookConfig.findFirst({
      where: { enabled: true },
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

    const bodyString = JSON.stringify({
      text: `🚨 *[Veydris Security Alert]* ${criticalFindings.length} Critical & ${highFindings.length} High vulnerabilities detected on *${targetName}* (${targetUrl}). New Posture Score: ${newSecurityScore}/100.`,
      content: `🚨 [Veydris Security Alert] Critical vulnerabilities detected on ${targetName} (${targetUrl})`,
      ...payload,
    });

    // Compute standard HMAC-SHA256 signature for tamper-proof webhook verification
    const signingSecret = process.env.WEBHOOK_SECRET || "veydris_webhook_default_signing_key";
    const signature = crypto.createHmac("sha256", signingSecret).update(bodyString).digest("hex");
    const timestamp = Math.floor(Date.now() / 1000).toString();

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 4000);

    const res = await fetch(config.url, {
      method: "POST",
      signal: controller.signal,
      headers: {
        "Content-Type": "application/json",
        "User-Agent": "Veydris-Autonomous-Alerting/1.0",
        "X-Veydris-Event": payload.event,
        "X-Veydris-Timestamp": timestamp,
        "X-Veydris-Signature": `sha256=${signature}`,
      },
      body: bodyString,
    });

    clearTimeout(timeoutId);

    // Update dispatch timestamp
    await prisma.webhookConfig.update({
      where: { id: config.id },
      data: { lastDispatchedAt: new Date() },
    });

    if (!res.ok) {
      WebhookDlqManager.enqueue(config.url, JSON.parse(bodyString), `HTTP ${res.status}`);
    }

    return {
      dispatched: res.ok,
      message: res.ok
        ? `Alert dispatched to ${config.url} (HTTP ${res.status})`
        : `Webhook server responded with HTTP ${res.status} (enqueued to DLQ for exponential retry)`,
    };
  } catch (err: any) {
    try {
      const config = await prisma.webhookConfig.findFirst({ where: { enabled: true } });
      if (config?.url) {
        WebhookDlqManager.enqueue(config.url, { targetName, targetUrl, findingsCount: findings.length }, err.message);
      }
    } catch {}

    return { dispatched: false, message: `Webhook dispatch failed: ${err.message} (enqueued to DLQ)` };
  }
}
