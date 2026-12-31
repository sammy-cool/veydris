import path from "node:path";
import { afterEach, expect, it, vi } from "vitest";
import { getDatabaseConnection, getPrismaCliDatabaseUrl, getSqliteDatabaseUrl, getTursoConfig, toLibSqlFileUrl } from "@/lib/db/connection.mjs";
import { backupChecksum, inspectBackupSnapshot, MAX_BACKUP_BYTES, readBackupSnapshot } from "@/lib/backup/snapshotIntegrity";
import { calculateCvssV3BaseScore, generateCvssVectorForFinding } from "@/lib/domain/calculator";
import { createSignedSessionToken, verifySignedSessionToken } from "@/lib/auth/sessionToken";
import { GET, HEAD } from "@/app/api/health/route";
import * as system from "@/lib/repositories/systemRepository";
import { getClientIp } from "@/lib/security/rateLimiter";

afterEach(() => { vi.restoreAllMocks(); vi.unstubAllEnvs(); vi.unstubAllGlobals(); });
const production = { NODE_ENV: "production" } as const;
it.each(["http", "ws"])("rejects insecure production %s configurations even with credentials", protocol => {
  expect(() => getDatabaseConnection({ ...production, TURSO_DATABASE_URL: protocol + "://db.example.test", TURSO_TOKEN: "private" })).toThrow(/TLS/);
});
it.each(["https", "wss", "libsql"])("keeps authenticated %s storage separate from local Prisma commands", protocol => {
  const url = protocol + "://db.example.test";
  expect(() => getTursoConfig({ ...production, DATABASE_URL: url })).toThrow(/requires TURSO/);
  const env = { ...production, DATABASE_URL: url, TURSO_TOKEN: "fixture" };
  expect(getDatabaseConnection(env)).toEqual({ config: { url, authToken: "fixture" } });
  expect(getPrismaCliDatabaseUrl(env)).toBe("");
  expect(() => getSqliteDatabaseUrl(env)).toThrow(/remote storage/);
});
it("refuses implicit production storage and accidental local fallback", () => {
  expect(() => getDatabaseConnection(production)).toThrow(/explicitly configured/);
  const remoteOnly = { VEYDRIS_REQUIRE_REMOTE_DB: "true", DATABASE_URL: "file:local.db" };
  expect(() => getDatabaseConnection(remoteOnly)).toThrow(/remote database/);
  expect(getPrismaCliDatabaseUrl(remoteOnly)).toBe("");
  expect(getPrismaCliDatabaseUrl(production)).toBe("");
  expect(() => getTursoConfig({ TURSO_AUTH_TOKEN: "fixture" })).toThrow(/without a remote/);
});
it.each(["file:", "file::memory:", "file:store.db?mode=ro", "file:store.db#fragment"])("rejects malformed local paths %s", DATABASE_URL => {
  expect(() => getDatabaseConnection({ DATABASE_URL })).toThrow(/Invalid SQLite/);
});
it("preserves spaces and drive letters without changing SQLite timestamp units", () => {
  const root = path.resolve("workspace with spaces");
  const env = { DATABASE_URL: "file:records.db", VEYDRIS_PROJECT_ROOT: root };
  expect(getPrismaCliDatabaseUrl(env)).toBe("file:" + path.join(root, "prisma", "records.db"));
  expect(getDatabaseConnection(env).options).toEqual({ timestampFormat: "unixepoch-ms" });
  expect(toLibSqlFileUrl("file:///D:/Veydris/records.db")).toBe("file:D:/Veydris/records.db");
});

it.each([
  [{ targets: [null] }, {}, "Invalid snapshot section"],
  [{ targets: [{}] }, { targets: 0 }, "count mismatch"],
  [{ targets: [] }, { auditLogs: 2 }, "no section"],
  [{ unknown: [] }, {}, "no recognized"],
])("checks record shape and counts independently of a matching checksum (%s)", async (data, counts, reason) => {
  const body = { schemaVersion: 2, data, counts };
  await expect(inspectBackupSnapshot({ ...body, checksum: await backupChecksum(body) })).rejects.toThrow(String(reason));
});
it("allows inspection only and rejects unrecognized snapshot actions", async () => {
  const body = { schemaVersion: 2, data: { targets: [{}] } };
  const checksum = await backupChecksum(body);
  await expect(inspectBackupSnapshot({ ...body, checksum, action: "replace" })).rejects.toThrow(/Unsupported snapshot action/);
  expect(await inspectBackupSnapshot({ ...body, checksum, action: "restore" })).toEqual({ restoreRequested: true, counts: { targets: 1 } });
});
it("bounds declared and streamed snapshot bytes independently", async () => {
  const url = "https://app.invalid/api/backup";
  for (const request of [
    new Request(url, { method: "POST", body: "{}", headers: { "content-length": String(MAX_BACKUP_BYTES + 1) } }),
    new Request(url, { method: "POST", body: new Uint8Array(MAX_BACKUP_BYTES + 1) }),
  ]) await expect(readBackupSnapshot(request)).rejects.toMatchObject({ status: 413 });
});
it("distinguishes unreadable, empty and cancelled snapshots", async () => {
  const url = "https://app.invalid/api/backup";
  const controller = new AbortController();
  const pending = new Request(url, { method: "POST", body: "{}", signal: controller.signal });
  controller.abort();
  await expect(readBackupSnapshot(pending)).rejects.toMatchObject({ status: 408 });
  await expect(readBackupSnapshot(new Request(url))).rejects.toThrow(/Missing snapshot/);
  await expect(readBackupSnapshot(new Request(url, { method: "POST", body: "[" }))).rejects.toThrow(/interrupted/);
});
it("keeps the liveness probe running during a DB outage while strict readiness fails", async () => {
  vi.spyOn(system, "probeDatabaseLatencyMs").mockRejectedValue(new Error("private host"));
  const live = await HEAD();
  expect(live.status).toBe(200);
  expect(live.headers.get("X-Veydris-Db-Status")).toBe("reconnecting");
  expect(live.headers.get("cache-control")).toContain("no-store");
  const ready = await GET(new Request("https://app.invalid/api/health?strict=true"));
  expect(ready.status).toBe(503);
  expect(await ready.text()).not.toContain("private host");
});
it.each([
  ["HIGH", "Content policy", 6.5], ["HIGH", "Unknown", 7.5], ["MEDIUM", "Review", 5.3],
  ["LOW", "Review", 3.7], ["INFO", "Notice", 0],
] as const)("preserves the recorded score mapping for %s / %s", (severity, title, score) => {
  expect(calculateCvssV3BaseScore(generateCvssVectorForFinding(severity, title))).toBe(score);
});
it("retains a temporary session only within its development process", async () => {
  vi.stubEnv("NODE_ENV", "development");
  vi.stubEnv("SESSION_SECRET", "");
  vi.stubGlobal("__veydrisEphemeralSessionSecret", undefined);
  const account = { email: "test@example.test", role: "AUDITOR", name: "Reviewer", uid: "user1", wid: "workspace1", tv: 0 } as const;
  const token = await createSignedSessionToken(account);
  expect((await verifySignedSessionToken(token)).valid).toBe(true);
  vi.stubGlobal("__veydrisEphemeralSessionSecret", undefined);
  expect((await verifySignedSessionToken(token)).valid).toBe(false);
});
it("selects the normalized edge address ahead of the fallback chain", () => {
  const req = new Request("https://app.invalid", { headers: { "x-real-ip": " 2001:db8::2 ", "x-forwarded-for": "192.0.2.1" } });
  expect(getClientIp(req)).toBe("2001:db8::2");
});
