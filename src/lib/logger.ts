import { BRAND } from "@/config/brand";

export type LogLevel = "info" | "warn" | "error";

const SENSITIVE_KEY_PATTERN =
  /password|secret|token|apikey|api_key|keyhash|jwt|session|credential|privatekey|authorization|cookie|totpsecret|passwordhash/i;

function sanitizeObjectMeta(value: object, depth: number, visited: WeakSet<object>): unknown {
  if (visited.has(value)) return "[Circular]";
  visited.add(value);
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeMeta(item, depth + 1, visited));
  }
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    out[k] = SENSITIVE_KEY_PATTERN.test(k) ? "[REDACTED]" : sanitizeMeta(v, depth + 1, visited);
  }
  return out;
}

function sanitizeMeta(
  value: unknown,
  depth = 0,
  visited = new WeakSet<object>()
): unknown {
  if (value === null || value === undefined) return value;
  if (depth > 4) return "[Truncated]";
  if (value instanceof Date) return value.toISOString();
  if (typeof value === "string") {
    return value.replace(/Bearer\s+[a-z0-9._-]+/gi, "Bearer [REDACTED]");
  }
  if (value instanceof Error) {
    return {
      name: value.name,
      message: value.message,
      ...(process.env.NODE_ENV !== "production" && value.stack ? { stack: value.stack } : {}),
    };
  }
  if (typeof value === "object") {
    return sanitizeObjectMeta(value, depth, visited);
  }
  return value;
}

function writeLog(level: LogLevel, message: string, meta?: Record<string, unknown>): void {
  const entry = {
    timestamp: new Date().toISOString(),
    level,
    service: BRAND.name.toLowerCase(),
    message,
    ...(meta ? (sanitizeMeta(meta) as Record<string, unknown>) : {}),
  };

  let line: string;
  try {
    line = JSON.stringify(entry);
  } catch {
    line = JSON.stringify({
      timestamp: entry.timestamp,
      level: entry.level,
      service: entry.service,
      message,
      serializationError: true,
    });
  }
  if (level === "error") {
    console.error(line);
  } else if (level === "warn") {
    console.warn(line);
  } else if (process.env.NODE_ENV !== "test") {
    console.info(line);
  }
}

/**
 * Structured, PII/Secret-redacting JSON logger.
 */
export const logger = {
  info: (message: string, meta?: Record<string, unknown>) => writeLog("info", message, meta),
  warn: (message: string, meta?: Record<string, unknown>) => writeLog("warn", message, meta),
  error: (message: string, meta?: Record<string, unknown>) => writeLog("error", message, meta),
};
