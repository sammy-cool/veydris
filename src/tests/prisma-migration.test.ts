import { describe, expect, it } from "vitest";
import { PrismaClient } from "@prisma/client";
import { PrismaLibSql } from "@prisma/adapter-libsql";
import path from "node:path";
import os from "node:os";
import { fileURLToPath, pathToFileURL } from "node:url";
import { mkdtemp, rm } from "node:fs/promises";
import { getDatabaseConnection, getSqliteDatabaseUrl, toLibSqlFileUrl } from "@/lib/db/connection.mjs";

describe("Prisma 7 database compatibility", () => {
  const projectRoot = path.join(os.tmpdir(), "veydris-path-test");

  it("keeps schema-relative SQLite paths and accepts an absolute database URL", () => {
    const defaultUrl = `file:${path.join(projectRoot, "prisma", "dev.db")}`;
    expect(getSqliteDatabaseUrl({}, projectRoot)).toBe(defaultUrl);
    expect(getSqliteDatabaseUrl({ DATABASE_URL: "file:./dev.db" }, projectRoot)).toBe(defaultUrl);
    expect(getSqliteDatabaseUrl({ DATABASE_URL: "libsql://example.turso.io" }, projectRoot)).toBe(defaultUrl);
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
    const adapter = new PrismaLibSql(
      { url: toLibSqlFileUrl(pathToFileURL(path.join(directory, "compatibility.db")).href) },
      { timestampFormat: "unixepoch-ms" },
    );
    const client = new PrismaClient({ adapter });
    const originalDate = new Date("2025-01-02T03:04:05.000Z");
    const nextDate = new Date("2026-02-03T04:05:06.000Z");

    try {
      await client.$executeRawUnsafe(`CREATE TABLE "Workspace" (
        "id" TEXT PRIMARY KEY, "name" TEXT NOT NULL, "slug" TEXT UNIQUE NOT NULL,
        "plan" TEXT NOT NULL DEFAULT 'FREE', "createdAt" DATETIME NOT NULL,
        "updatedAt" DATETIME NOT NULL
      )`);
      await client.$executeRaw`
        INSERT INTO "Workspace" ("id", "name", "slug", "createdAt", "updatedAt")
        VALUES ('existing', 'Existing workspace', 'existing', ${originalDate.getTime()}, ${originalDate.getTime()})
      `;

      const existing = await client.workspace.findUniqueOrThrow({ where: { id: "existing" } });
      expect(existing.createdAt).toEqual(originalDate);
      expect(existing.updatedAt).toEqual(originalDate);

      await client.workspace.create({
        data: {
          id: "new",
          name: "New workspace",
          slug: "new",
          createdAt: nextDate,
          updatedAt: nextDate,
        },
      });
      const stored = await client.$queryRaw<Array<{ kind: string; value: bigint | number }>>`
        SELECT typeof("createdAt") AS "kind", CAST("createdAt" AS INTEGER) AS "value" FROM "Workspace" WHERE "id" = 'new'
      `;
      expect(stored[0].kind).toBe("integer");
      expect(Number(stored[0].value)).toBe(nextDate.getTime());
      const laterRows = await client.workspace.findMany({
        where: { createdAt: { gt: originalDate } },
        select: { id: true },
      });
      expect(laterRows).toEqual([{ id: "new" }]);

      const defaultDateRow = await client.workspace.create({
        data: { id: "default-date", name: "Default timestamp", slug: "default-date" },
      });
      const defaultStorage = await client.$queryRaw<Array<{ kind: string; value: bigint | number }>>`
        SELECT typeof("createdAt") AS "kind", CAST("createdAt" AS INTEGER) AS "value"
        FROM "Workspace" WHERE "id" = 'default-date'
      `;
      expect(defaultStorage[0].kind).toBe("integer");
      expect(Number(defaultStorage[0].value)).toBe(defaultDateRow.createdAt.getTime());
      await expect(client.workspace.create({
        data: { id: "duplicate", name: "Duplicate slug", slug: "existing" },
      })).rejects.toMatchObject({ code: "P2002" });

      await client.$transaction([
        client.workspace.update({ where: { id: "existing" }, data: { name: "Updated workspace" } }),
        client.workspace.delete({ where: { id: "new" } }),
      ]);
      expect(await client.workspace.count()).toBe(2);
    } finally {
      await client.$disconnect();
      await rm(directory, { recursive: true, force: true });
    }
  });
});
