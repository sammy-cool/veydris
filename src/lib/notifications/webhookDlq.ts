import crypto from "node:crypto";
import { validateSsrfTarget } from "@/lib/security/ssrfValidator";

export interface DlqItem {
  id: string;
  url: string;
  payload: Record<string, unknown>;
  attempts: number;
  maxAttempts: number;
  nextRetryAt: number;
  createdAt: number;
  lastError: string;
  status: "PENDING" | "DELIVERED" | "DEAD_LETTER";
}

const RETRY_DELAYS_MS = [
  60 * 1000,       // 1 minute
  5 * 60 * 1000,   // 5 minutes
  15 * 60 * 1000,  // 15 minutes
];

const globalDlq = globalThis as unknown as {
  __veydris_webhook_dlq?: Map<string, DlqItem>;
};

const dlqStore = globalDlq.__veydris_webhook_dlq ?? new Map<string, DlqItem>();
const MAX_DLQ_ENTRIES = 1000;
let isProcessingRetries = false;

// Always share across Next.js route chunks in both production and development
globalDlq.__veydris_webhook_dlq = dlqStore;

function applyDlqRetryFailure(item: DlqItem, errorMessage: string): boolean {
  item.attempts++;
  if (item.attempts >= item.maxAttempts) {
    item.status = "DEAD_LETTER";
    item.lastError = errorMessage;
    return true;
  }
  const delay = RETRY_DELAYS_MS[Math.max(0, item.attempts - 1)] || 15 * 60 * 1000;
  item.nextRetryAt = Date.now() + delay;
  item.lastError = errorMessage;
  return false;
}

/**
 * Webhook Dead-Letter Queue (DLQ) & Exponential Backoff Delivery Engine
 * Guarantees automated critical alerting delivery across temporary network blips.
 */
export class WebhookDlqManager {
  /**
   * Enqueues a failed webhook for scheduled exponential retry.
   */
  public static enqueue(
    url: string,
    payload: Record<string, unknown>,
    errorMsg: string,
    maxAttempts = 3
  ): DlqItem {
    const id = `dlq-${Date.now()}-${crypto.randomBytes(4).toString("hex")}`;
    const nextRetryAt = Date.now() + (RETRY_DELAYS_MS[0] || 60000);

    const item: DlqItem = {
      id,
      url,
      payload,
      attempts: 1,
      maxAttempts,
      nextRetryAt,
      createdAt: Date.now(),
      lastError: errorMsg,
      status: "PENDING",
    };

    if (dlqStore.size >= MAX_DLQ_ENTRIES) {
      for (const [key, existing] of dlqStore.entries()) {
        if (existing.status !== "PENDING") {
          dlqStore.delete(key);
        }
        if (dlqStore.size < MAX_DLQ_ENTRIES) break;
      }
      if (dlqStore.size >= MAX_DLQ_ENTRIES) {
        const oldestKey = dlqStore.keys().next().value;
        if (oldestKey) dlqStore.delete(oldestKey);
      }
    }

    dlqStore.set(id, item);
    return item;
  }

  /**
   * Returns items currently due for delivery attempt.
   */
  public static getDueItems(now = Date.now()): DlqItem[] {
    const due: DlqItem[] = [];
    for (const item of dlqStore.values()) {
      if (item.status === "PENDING" && item.nextRetryAt <= now) {
        due.push(item);
      }
    }
    return due;
  }

  private static async deliverDlqItem(item: DlqItem): Promise<"delivered" | "dead_lettered" | "requeued"> {
    const ssrf = await validateSsrfTarget(item.url);
    if (!ssrf.valid) {
      item.status = "DEAD_LETTER";
      item.lastError = `Blocked by SSRF filter: ${ssrf.error}`;
      return "dead_lettered";
    }

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 4000);
    try {
      const bodyStr = JSON.stringify(item.payload);
      const secret = process.env.WEBHOOK_SECRET?.trim() || "";
      const signature = secret
        ? crypto.createHmac("sha256", secret).update(bodyStr).digest("hex")
        : undefined;

      const res = await fetch(item.url, {
        method: "POST",
        signal: controller.signal,
        redirect: "manual",
        headers: {
          "Content-Type": "application/json",
          "User-Agent": "Veydris-DLQ-Worker/1.0",
          "X-Veydris-Delivery-Attempt": String(item.attempts + 1),
          ...(signature ? { "X-Veydris-Signature": `sha256=${signature}` } : {}),
        },
        body: bodyStr,
      }).catch(() => null);

      await res?.body?.cancel().catch(() => {});

      if (res && res.ok) {
        item.status = "DELIVERED";
        return "delivered";
      }

      const errMsg = res ? `HTTP ${res.status}` : "Connection timeout / network unreachable";
      return applyDlqRetryFailure(item, errMsg) ? "dead_lettered" : "requeued";
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      return applyDlqRetryFailure(item, msg) ? "dead_lettered" : "requeued";
    } finally {
      clearTimeout(timeoutId);
    }
  }

  /**
   * Processes all pending due items in the DLQ.
   */
  public static async processRetries(): Promise<{
    processed: number;
    delivered: number;
    deadLettered: number;
  }> {
    if (isProcessingRetries) {
      return { processed: 0, delivered: 0, deadLettered: 0 };
    }
    isProcessingRetries = true;
    try {
      const due = this.getDueItems();
      let delivered = 0;
      let deadLettered = 0;

      for (const item of due) {
        const outcome = await this.deliverDlqItem(item);
        if (outcome === "delivered") delivered++;
        else if (outcome === "dead_lettered") deadLettered++;
      }

      this.purgeOldRecords();
      return { processed: due.length, delivered, deadLettered };
    } finally {
      isProcessingRetries = false;
    }
  }

  /**
   * Returns summary metrics for DLQ monitoring.
   */
  public static getStats() {
    let pending = 0;
    let delivered = 0;
    let deadLetter = 0;

    for (const item of dlqStore.values()) {
      if (item.status === "PENDING") pending++;
      else if (item.status === "DELIVERED") delivered++;
      else if (item.status === "DEAD_LETTER") deadLetter++;
    }

    return { total: dlqStore.size, pending, delivered, deadLetter };
  }

  /**
   * Cleans up finished items older than 24 hours.
   */
  public static purgeOldRecords(maxAgeMs = 24 * 3600 * 1000): number {
    const cutoff = Date.now() - maxAgeMs;
    let purged = 0;
    for (const [id, item] of dlqStore.entries()) {
      if (item.status !== "PENDING" && item.createdAt < cutoff) {
        dlqStore.delete(id);
        purged++;
      }
    }
    return purged;
  }
}
