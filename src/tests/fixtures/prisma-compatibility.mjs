import assert from "node:assert/strict";
import { PrismaClient } from "@prisma/client";
import { PrismaLibSql } from "@prisma/adapter-libsql";
import { toLibSqlFileUrl } from "../../lib/db/connection.mjs";

const databaseUrl = process.argv[2];
assert.ok(databaseUrl, "Expected an explicit temporary SQLite file URL");
assert.equal(new URL(databaseUrl).protocol, "file:", "The compatibility fixture requires a local database");

const adapter = new PrismaLibSql(
  { url: toLibSqlFileUrl(databaseUrl) },
  { timestampFormat: "unixepoch-ms" },
);
const client = new PrismaClient({ adapter });
const originalDate = new Date("2025-01-02T03:04:05.000Z");
const nextDate = new Date("2026-02-03T04:05:06.000Z");
const failures = [];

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
  assert.deepEqual(existing.createdAt, originalDate);
  assert.deepEqual(existing.updatedAt, originalDate);

  await client.workspace.create({
    data: {
      id: "new",
      name: "New workspace",
      slug: "new",
      createdAt: nextDate,
      updatedAt: nextDate,
    },
  });
  const stored = await client.$queryRaw`
    SELECT typeof("createdAt") AS "kind", CAST("createdAt" AS INTEGER) AS "value" FROM "Workspace" WHERE "id" = 'new'
  `;
  assert.equal(stored[0].kind, "integer");
  assert.equal(Number(stored[0].value), nextDate.getTime());
  const laterRows = await client.workspace.findMany({
    where: { createdAt: { gt: originalDate } },
    select: { id: true },
  });
  assert.deepEqual(laterRows, [{ id: "new" }]);

  const defaultDateRow = await client.workspace.create({
    data: { id: "default-date", name: "Default timestamp", slug: "default-date" },
  });
  const defaultStorage = await client.$queryRaw`
    SELECT typeof("createdAt") AS "kind", CAST("createdAt" AS INTEGER) AS "value"
    FROM "Workspace" WHERE "id" = 'default-date'
  `;
  assert.equal(defaultStorage[0].kind, "integer");
  assert.equal(Number(defaultStorage[0].value), defaultDateRow.createdAt.getTime());
  await assert.rejects(client.workspace.create({
    data: { id: "duplicate", name: "Duplicate slug", slug: "existing" },
  }), { code: "P2002" });

  await client.$transaction([
    client.workspace.update({ where: { id: "existing" }, data: { name: "Updated workspace" } }),
    client.workspace.delete({ where: { id: "new" } }),
  ]);
  assert.equal(await client.workspace.count(), 2);
} catch (error) {
  failures.push(error);
}

try {
  await client.$disconnect();
} catch (error) {
  failures.push(error);
}

if (failures.length === 1) throw failures[0];
if (failures.length > 1) throw new AggregateError(failures, "SQLite compatibility and disconnect both failed");

process.stdout.write("Prisma compatibility assertions passed\n");
