import { describe, it, expect, afterEach } from "vitest";
import { getTursoConfig, isTursoActive, ensureSqlitePragmas } from "@/lib/db/prisma";
import { TURSO_SCHEMA_STATEMENTS } from "@/lib/db/tursoSchemaDdl";
import { PrismaClient } from "@prisma/client";
import { PrismaLibSql } from "@prisma/adapter-libsql";

describe("Turso libSQL Cloud Database Adapter", () => {
  const origTursoUrl = process.env.TURSO_DATABASE_URL;
  const origTursoToken = process.env.TURSO_AUTH_TOKEN;
  const origLegacyToken = process.env.TURSO_TOKEN;
  const origDbUrl = process.env.DATABASE_URL;

  afterEach(() => {
    if (origTursoUrl !== undefined) process.env.TURSO_DATABASE_URL = origTursoUrl;
    else delete process.env.TURSO_DATABASE_URL;

    if (origTursoToken !== undefined) process.env.TURSO_AUTH_TOKEN = origTursoToken;
    else delete process.env.TURSO_AUTH_TOKEN;

    if (origLegacyToken !== undefined) process.env.TURSO_TOKEN = origLegacyToken;
    else delete process.env.TURSO_TOKEN;

    if (origDbUrl !== undefined) process.env.DATABASE_URL = origDbUrl;
    else delete process.env.DATABASE_URL;
  });

  it("reports inactive by default in local offline environment", () => {
    delete process.env.TURSO_DATABASE_URL;
    delete process.env.DATABASE_URL;
    expect(isTursoActive()).toBe(false);
    expect(getTursoConfig()).toBeNull();
  });

  it("detects Turso configuration when TURSO_DATABASE_URL is provided", () => {
    process.env.TURSO_DATABASE_URL = "libsql://veydris-db-test.turso.io";
    process.env.TURSO_AUTH_TOKEN = "dummy-auth-token-xyz";

    expect(isTursoActive()).toBe(true);
    const config = getTursoConfig();
    expect(config).not.toBeNull();
    expect(config?.url).toBe("libsql://veydris-db-test.turso.io");
    expect(config?.authToken).toBe("dummy-auth-token-xyz");
  });

  it("detects Turso when DATABASE_URL uses libsql:// protocol", () => {
    delete process.env.TURSO_DATABASE_URL;
    process.env.DATABASE_URL = "libsql://veydris-db-edge.turso.io";
    process.env.TURSO_TOKEN = "edge-token-123";

    expect(isTursoActive()).toBe(true);
    const config = getTursoConfig();
    expect(config?.url).toBe("libsql://veydris-db-edge.turso.io");
    expect(config?.authToken).toBe("edge-token-123");
  });

  it("verifies PrismaLibSql adapter can execute queries against in-memory libSQL instance", async () => {
    const adapter = new PrismaLibSql({
      url: ":memory:",
    });
    const memoryPrisma = new PrismaClient({ adapter });

    // Execute sample DDL and query
    await memoryPrisma.$executeRawUnsafe(
      `CREATE TABLE "TestEntity" ("id" TEXT PRIMARY KEY, "name" TEXT NOT NULL);`
    );
    await memoryPrisma.$executeRawUnsafe(
      `INSERT INTO "TestEntity" ("id", "name") VALUES ('e1', 'Enterprise Security');`
    );

    const rows = await memoryPrisma.$queryRawUnsafe<Array<{ id: string; name: string }>>(
      `SELECT * FROM "TestEntity";`
    );

    expect(rows).toHaveLength(1);
    expect(rows[0].name).toBe("Enterprise Security");
  });

  it("successfully parses and runs pre-compiled TURSO_SCHEMA_STATEMENTS DDL statements", async () => {
    expect(TURSO_SCHEMA_STATEMENTS.length).toBeGreaterThan(10);

    const adapter = new PrismaLibSql({ url: ":memory:" });
    const memoryPrisma = new PrismaClient({ adapter });

    for (const stmt of TURSO_SCHEMA_STATEMENTS) {
      await memoryPrisma.$executeRawUnsafe(stmt);
    }
    // Re-running DDL must be 100% idempotent for existing Turso databases
    for (const stmt of TURSO_SCHEMA_STATEMENTS) {
      await memoryPrisma.$executeRawUnsafe(stmt);
    }

    // Verify all key tables exist
    const tables = await memoryPrisma.$queryRawUnsafe<Array<{ name: string }>>(
      `SELECT name FROM sqlite_master WHERE type='table';`
    );
    const tableNames = tables.map((t) => t.name);
    expect(tableNames).toContain("User");
    expect(tableNames).toContain("Target");
    expect(tableNames).toContain("ScanJob");
    expect(tableNames).toContain("Vulnerability");
    expect(tableNames).toContain("ComplianceAudit");
  });

  it("ensureSqlitePragmas handles execution gracefully without throwing", async () => {
    await expect(ensureSqlitePragmas()).resolves.not.toThrow();
  });
});
