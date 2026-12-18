import { describe, expect, it } from "vitest";
import { execFile } from "node:child_process";
import path from "node:path";
import os from "node:os";
import { fileURLToPath, pathToFileURL } from "node:url";
import { mkdtemp, rm } from "node:fs/promises";
import { promisify } from "node:util";
import { getDatabaseConnection, getPrismaCliDatabaseUrl, getSqliteDatabaseUrl, toLibSqlFileUrl } from "@/lib/db/connection.mjs";

const execFileAsync = promisify(execFile);

describe("Prisma 7 database compatibility", () => {
  const projectRoot = path.join(os.tmpdir(), "veydris-path-test");

  it("keeps schema-relative SQLite paths and accepts an absolute database URL", () => {
    const defaultUrl = `file:${path.join(projectRoot, "prisma", "dev.db")}`;
    expect(getSqliteDatabaseUrl({}, projectRoot)).toBe(defaultUrl);
    expect(getSqliteDatabaseUrl({ DATABASE_URL: "file:./dev.db" }, projectRoot)).toBe(defaultUrl);
    expect(() => getSqliteDatabaseUrl({ DATABASE_URL: "libsql://example.turso.io" }, projectRoot)).toThrow(/remote storage/);
    expect(getPrismaCliDatabaseUrl({ DATABASE_URL: "libsql://example.turso.io" }, projectRoot)).toBe("");
    const absolutePath = path.join(projectRoot, "custom database.db");
    const absoluteUrl = pathToFileURL(absolutePath).href;
    expect(getSqliteDatabaseUrl({ DATABASE_URL: absoluteUrl }, projectRoot)).toBe(`file:${absolutePath}`);
  });

  it("preserves local epoch timestamps and existing remote libSQL options", () => {
    expect(getDatabaseConnection({}, projectRoot)).toEqual({
      config: { url: toLibSqlFileUrl(pathToFileURL(path.join(projectRoot, "prisma", "dev.db")).href) },
      options: { timestampFormat: "unixepoch-ms" },
    });
    expect(getDatabaseConnection({
      TURSO_DATABASE_URL: " libsql://example.turso.io ",
      TURSO_AUTH_TOKEN: " test-token ",
    }, projectRoot)).toEqual({
      config: { url: "libsql://example.turso.io", authToken: "test-token" },
    });
  });

  it("uses the CLI's explicit project root without changing the caller's directory", () => {
    const callerDirectory = process.cwd();
    const connection = getDatabaseConnection({ VEYDRIS_PROJECT_ROOT: projectRoot });
    expect(connection.config.url).toBe(
      toLibSqlFileUrl(pathToFileURL(path.join(projectRoot, "prisma", "dev.db")).href),
    );
    expect(process.cwd()).toBe(callerDirectory);
  });

  it("keeps Windows drive paths absolute for the libSQL native driver", () => {
    const databaseUrl = "file:///D:/projects/Veydris%20test/prisma/dev.db";
    const nativeUrl = toLibSqlFileUrl(databaseUrl);
    expect(nativeUrl).toBe("file:D:/projects/Veydris%20test/prisma/dev.db");
    const nativePath = decodeURIComponent(nativeUrl.slice("file:".length));
    expect(path.win32.resolve("D:\\other-directory", nativePath)).toBe(
      "D:\\projects\\Veydris test\\prisma\\dev.db",
    );
    const cliPath = fileURLToPath(databaseUrl, { windows: true });
    const cliUrl = `file:${cliPath}`;
    expect(path.win32.resolve("D:\\other-directory", cliUrl.slice("file:".length))).toBe(
      "D:\\projects\\Veydris test\\prisma\\dev.db",
    );
    expect(toLibSqlFileUrl("file:///tmp/veydris.db")).toBe("file:///tmp/veydris.db");
  });

  it("reads existing epoch-millisecond rows and writes compatible dates through the adapter", async () => {
    const directory = await mkdtemp(path.join(os.tmpdir(), "veydris prisma7-"));
    const fixture = fileURLToPath(new URL("./fixtures/prisma-compatibility.mjs", import.meta.url));
    const databaseUrl = pathToFileURL(path.join(directory, "compatibility.db")).href;
    const failures: unknown[] = [];

    // Native SQLite statements can retain file handles after $disconnect().
    // Finish the owning process before deleting its database, including on Windows.
    try {
      const { stdout } = await execFileAsync(process.execPath, [fixture, databaseUrl], {
        timeout: 15_000,
        windowsHide: true,
      });
      expect(stdout.trim()).toBe("Prisma compatibility assertions passed");
    } catch (error) {
      failures.push(error);
    }

    try {
      await rm(directory, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    } catch (error) {
      failures.push(error);
    }

    if (failures.length === 1) throw failures[0];
    if (failures.length > 1) throw new AggregateError(failures, "SQLite compatibility and cleanup both failed");
  });
});
