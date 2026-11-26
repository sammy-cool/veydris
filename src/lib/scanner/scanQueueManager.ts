/**
 * In-Process Scan Concurrency & Memory Protection Queue Manager
 * 
 * Enforces a strict semaphore (default MAX_CONCURRENT = 2) on active scans
 * to guarantee that Node.js heap memory remains well below the 512MB RAM cap
 * on Render Free Tier and memory-constrained production pods.
 */

import { ScanProfile } from "@/types";
import { SCANNER_CONSTANTS } from "@/constants";
import { broadcastSystemEvent } from "@/lib/events/systemEventBus";

export interface QueuedScanTask {
  scanJobId: string;
  targetId: string;
  targetUrl: string;
  profile: ScanProfile;
  mockMode: boolean;
  executeFn: (
    scanJobId: string,
    targetId: string,
    targetUrl: string,
    profile: ScanProfile,
    mockMode: boolean
  ) => Promise<unknown>;
}

export interface QueueState {
  maxConcurrent: number;
  activeCount: number;
  queuedCount: number;
  activeScanIds: string[];
  queuedScanIds: string[];
}

interface ScanQueueGlobalState {
  __veydris_scan_queue_active: Set<string>;
  __veydris_scan_queue_pending: QueuedScanTask[];
}

const queueGlobal = globalThis as unknown as ScanQueueGlobalState;

if (!queueGlobal.__veydris_scan_queue_active) {
  queueGlobal.__veydris_scan_queue_active = new Set<string>();
}
if (!queueGlobal.__veydris_scan_queue_pending) {
  queueGlobal.__veydris_scan_queue_pending = [];
}

export function getMaxConcurrentScans(): number {
  const envVal = process.env.MAX_CONCURRENT_SCANS;
  if (envVal) {
    const parsed = parseInt(envVal, 10);
    if (!isNaN(parsed) && parsed > 0) {
      return parsed;
    }
  }
  return SCANNER_CONSTANTS.DEFAULT_MAX_CONCURRENT_SCANS;
}

/**
 * Returns current status of the concurrency queue.
 */
export function getScanQueueState(): QueueState {
  return {
    maxConcurrent: getMaxConcurrentScans(),
    activeCount: queueGlobal.__veydris_scan_queue_active.size,
    queuedCount: queueGlobal.__veydris_scan_queue_pending.length,
    activeScanIds: Array.from(queueGlobal.__veydris_scan_queue_active),
    queuedScanIds: queueGlobal.__veydris_scan_queue_pending.map((t) => t.scanJobId),
  };
}

/**
 * Triggers the next queued task if capacity is available.
 */
function processNextInQueue(): void {
  const max = getMaxConcurrentScans();
  if (queueGlobal.__veydris_scan_queue_active.size >= max) {
    return;
  }

  const nextTask = queueGlobal.__veydris_scan_queue_pending.shift();
  if (!nextTask) {
    return;
  }

  queueGlobal.__veydris_scan_queue_active.add(nextTask.scanJobId);

  broadcastSystemEvent("SCAN_PROGRESS", {
    scanId: nextTask.scanJobId,
    targetId: nextTask.targetId,
    status: "RUNNING",
    progress: 5,
    message: "Capacity available. Starting queued audit run...",
  });

  void nextTask
    .executeFn(
      nextTask.scanJobId,
      nextTask.targetId,
      nextTask.targetUrl,
      nextTask.profile,
      nextTask.mockMode
    )
    .catch((err) => {
      console.error(`[ScanQueueManager] Queued scan ${nextTask.scanJobId} failed:`, err);
    })
    .finally(() => {
      releaseScanSlot(nextTask.scanJobId);
    });
}

/**
 * Releases a concurrency slot when a scan completes or fails.
 * Triggers explicit garbage collection if available and processes next in line.
 */
export function releaseScanSlot(scanJobId: string): void {
  queueGlobal.__veydris_scan_queue_active.delete(scanJobId);

  // Trigger optional manual garbage collection to reclaim memory immediately
  try {
    const globalObj = globalThis as unknown as { gc?: () => void };
    if (typeof globalObj.gc === "function") {
      globalObj.gc();
    }
  } catch {
    // Ignore if gc is unavailable
  }

  processNextInQueue();
}

/**
 * Submits a scan to the concurrency manager.
 * If capacity exists, executes immediately.
 * If at capacity, queues the task and returns queued status.
 */
export function submitScanToQueue(task: QueuedScanTask): {
  executedImmediately: boolean;
  status: "RUNNING" | "QUEUED";
  queuePosition: number;
} {
  const max = getMaxConcurrentScans();

  if (queueGlobal.__veydris_scan_queue_active.size < max) {
    queueGlobal.__veydris_scan_queue_active.add(task.scanJobId);

    // Run asynchronously
    void task
      .executeFn(
        task.scanJobId,
        task.targetId,
        task.targetUrl,
        task.profile,
        task.mockMode
      )
      .catch((err) => {
        console.error(`[ScanQueueManager] Immediate scan ${task.scanJobId} failed:`, err);
      })
      .finally(() => {
        releaseScanSlot(task.scanJobId);
      });

    return {
      executedImmediately: true,
      status: "RUNNING",
      queuePosition: 0,
    };
  }

  // Queue behind existing tasks
  queueGlobal.__veydris_scan_queue_pending.push(task);
  const position = queueGlobal.__veydris_scan_queue_pending.length;

  broadcastSystemEvent("SCAN_PROGRESS", {
    scanId: task.scanJobId,
    targetId: task.targetId,
    status: "QUEUED",
    progress: 0,
    queuePosition: position,
    message: `Scan queued (Position ${position}). Will execute automatically when active audit runs complete.`,
  });

  return {
    executedImmediately: false,
    status: "QUEUED",
    queuePosition: position,
  };
}

/**
 * Clears queue state (mainly for testing).
 */
export function resetScanQueueStateForTests(): void {
  queueGlobal.__veydris_scan_queue_active.clear();
  queueGlobal.__veydris_scan_queue_pending = [];
}
