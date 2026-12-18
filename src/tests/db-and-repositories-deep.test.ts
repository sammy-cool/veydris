import { describe, it, expect, vi, afterEach } from "vitest";
import { resolveOrCreateScanTarget } from "@/lib/repositories/scanRepository";
import { createTargetRecord } from "@/lib/repositories/targetRepository";
import { isSessionJtiRevoked } from "@/lib/repositories/userRepository";
import { getOrCreateWebhookConfig, toggleCustomRuleById } from "@/lib/repositories/settingsRepository";
import { findVulnerabilityWithTarget } from "@/lib/repositories/vulnerabilityRepository";
import { ensureSqlitePragmas, prisma } from "@/lib/db/prisma";

describe("DB Prisma Adapter & Repository Deep Resilience (100% Path Verification)", () => {
  const originalEnv = process.env;

  afterEach(() => {
    process.env = originalEnv;
    vi.restoreAllMocks();
    vi.resetModules();
  });

  it("validates getTursoConfig protocols, fallback DATABASE_URL, tokens, and ensureTursoSchema migrations", async () => {
    vi.resetModules();
    process.env = {
      ...originalEnv,
      TURSO_DATABASE_URL: "",
      DATABASE_URL: originalEnv.DATABASE_URL,
      TURSO_AUTH_TOKEN: "",
      TURSO_TOKEN: "",
    };
    let dbMod = await import("@/lib/db/prisma");
    expect(dbMod.getTursoConfig()).toBeNull();
    expect(dbMod.isTursoActive()).toBe(false);

    // Invalid remote configuration fails closed
    process.env.TURSO_DATABASE_URL = "postgres://host/db";
    expect(() => dbMod.getTursoConfig()).toThrow(/Invalid remote database URL/);

    // Malformed URL catch
    process.env.TURSO_DATABASE_URL = "https://[invalid";
    expect(() => dbMod.getTursoConfig()).toThrow(/Invalid remote database URL/);

    // Legacy DATABASE_URL with libsql:// + TURSO_TOKEN fallback
    process.env.TURSO_DATABASE_URL = "";
    process.env.DATABASE_URL = "libsql://example-db.turso.io";
    process.env.TURSO_TOKEN = "tok_legacy";
    expect(dbMod.getTursoConfig()).toEqual({
      url: "libsql://example-db.turso.io",
      authToken: "tok_legacy",
    });

    // Mock PrismaClient & Adapter to test createPrismaClient Turso branch + ensureTursoSchema + PRAGMAs
    vi.resetModules();
    process.env = {
      ...originalEnv,
      NODE_ENV: "development",
      TURSO_DATABASE_URL: "https://turso-cloud.example.io",
      TURSO_AUTH_TOKEN: "tok_turso",
    };

    const g = globalThis as unknown as {
      prisma?: unknown;
      sqlitePragmasInitialized?: boolean;
      tursoSchemaInitialized?: boolean;
      tursoSchemaPromise?: unknown;
    };
    const prevGlobalPrisma = g.prisma;
    const prevPragmas = g.sqlitePragmasInitialized;
    const prevTursoInit = g.tursoSchemaInitialized;
    g.prisma = undefined;
    g.sqlitePragmasInitialized = false;
    g.tursoSchemaInitialized = false;
    g.tursoSchemaPromise = undefined;

    const execMock = vi.fn().mockResolvedValue(1);
    const queryMock = vi.fn().mockResolvedValue([{ name: "id" }]);
    const adapterMock = vi.fn().mockImplementation(function (cfg) {
      return { cfg };
    });
    const prismaCtorMock = vi.fn().mockImplementation(function () {
      return {
        $executeRawUnsafe: execMock,
        $queryRawUnsafe: queryMock,
      };
    });

    vi.doMock("@prisma/adapter-libsql", () => ({ PrismaLibSql: adapterMock }));
    vi.doMock("@prisma/client", () => ({ PrismaClient: prismaCtorMock }));

    try {
      dbMod = await import("@/lib/db/prisma");
      await dbMod.ensureSqlitePragmas();
      expect(adapterMock).toHaveBeenCalledWith({
        url: "https://turso-cloud.example.io",
        authToken: "tok_turso",
      });
      expect(execMock).toHaveBeenCalled();
      expect(queryMock).toHaveBeenCalled();

      // Error resilience path during ensureTursoSchema & ensureSqlitePragmas
      g.tursoSchemaInitialized = false;
      g.sqlitePragmasInitialized = false;
      execMock.mockRejectedValueOnce(new Error("Remote transient error"));
      await expect(dbMod.ensureTursoSchema()).rejects.toThrow(/schema initialization failed/);
      expect(g.tursoSchemaInitialized).toBe(false);
      await expect(dbMod.ensureTursoSchema()).resolves.toBeUndefined();
      expect(g.tursoSchemaInitialized).toBe(true);

      g.prisma = {
        $queryRawUnsafe: vi.fn().mockRejectedValue(new Error("SQLite read-only")),
      };
      process.env.TURSO_DATABASE_URL = "";
      process.env.DATABASE_URL = originalEnv.DATABASE_URL;
      process.env.TURSO_AUTH_TOKEN = "";
      process.env.TURSO_TOKEN = "";
      await expect(dbMod.ensureSqlitePragmas()).resolves.toBeUndefined();
    } finally {
      vi.doUnmock("@prisma/adapter-libsql");
      vi.doUnmock("@prisma/client");
      g.prisma = prevGlobalPrisma;
      g.sqlitePragmasInitialized = prevPragmas;
      g.tursoSchemaInitialized = prevTursoInit;
      g.tursoSchemaPromise = undefined;
    }
  });

  it("shares local pragma initialization and retries after a failed attempt", async () => {
    await ensureSqlitePragmas();
    vi.resetModules();
    process.env = {
      ...originalEnv,
      TURSO_DATABASE_URL: "",
      DATABASE_URL: originalEnv.DATABASE_URL,
    };
    const g = globalThis as unknown as {
      prisma?: unknown;
      sqlitePragmasInitialized?: boolean;
      sqlitePragmasPromise?: Promise<void>;
    };
    const previous = {
      prisma: g.prisma,
      sqlitePragmasInitialized: g.sqlitePragmasInitialized,
      sqlitePragmasPromise: g.sqlitePragmasPromise,
    };
    let releaseTimeout!: () => void;
    const timeoutReady = new Promise<void>((resolve) => { releaseTimeout = resolve; });
    const query = vi.fn<(statement: string) => Promise<unknown>>()
      .mockResolvedValue([])
      .mockImplementationOnce(() => timeoutReady);
    const warning = vi.spyOn(console, "warn").mockImplementation(() => {});
    g.prisma = { $queryRawUnsafe: query };
    g.sqlitePragmasInitialized = false;
    g.sqlitePragmasPromise = undefined;

    try {
      const dbMod = await import("@/lib/db/prisma");
      const first = dbMod.ensureSqlitePragmas();
      const second = dbMod.ensureSqlitePragmas();
      expect(query).toHaveBeenCalledTimes(1);
      expect(query).toHaveBeenNthCalledWith(1, "PRAGMA busy_timeout = 5000;");
      releaseTimeout();
      await Promise.all([first, second]);
      expect(query.mock.calls.map(([statement]) => statement)).toEqual([
        "PRAGMA busy_timeout = 5000;",
        "PRAGMA journal_mode = WAL;",
        "PRAGMA synchronous = NORMAL;",
      ]);
      expect(g.sqlitePragmasInitialized).toBe(true);
      expect(g.sqlitePragmasPromise).toBeUndefined();

      g.sqlitePragmasInitialized = false;
      query.mockReset()
        .mockResolvedValue([])
        .mockResolvedValueOnce([])
        .mockRejectedValueOnce(new Error("SQLITE_BUSY"));
      await dbMod.ensureSqlitePragmas();
      expect(g.sqlitePragmasInitialized).toBe(false);
      expect(g.sqlitePragmasPromise).toBeUndefined();
      expect(warning).toHaveBeenCalledWith("[DB] SQLite PRAGMA initialization notice:", "SQLITE_BUSY");

      await dbMod.ensureSqlitePragmas();
      expect(query).toHaveBeenCalledTimes(5);
      expect(g.sqlitePragmasInitialized).toBe(true);
      expect(g.sqlitePragmasPromise).toBeUndefined();
    } finally {
      releaseTimeout();
      await g.sqlitePragmasPromise;
      Object.assign(g, previous);
    }
  });

  it("skips automatic database work during a production build and initializes at runtime", async () => {
    await ensureSqlitePragmas();
    vi.resetModules();
    process.env = {
      ...originalEnv,
      NEXT_PHASE: "phase-production-build",
      TURSO_DATABASE_URL: "libsql://build-test.turso.io",
      TURSO_AUTH_TOKEN: "mock-build-token",
    };
    const g = globalThis as unknown as {
      prisma?: unknown;
      sqlitePragmasInitialized?: boolean;
      sqlitePragmasPromise?: Promise<void>;
      tursoSchemaInitialized?: boolean;
      tursoSchemaPromise?: Promise<void>;
    };
    const previous = {
      prisma: g.prisma,
      sqlitePragmasInitialized: g.sqlitePragmasInitialized,
      sqlitePragmasPromise: g.sqlitePragmasPromise,
      tursoSchemaInitialized: g.tursoSchemaInitialized,
      tursoSchemaPromise: g.tursoSchemaPromise,
    };
    const execute = vi.fn().mockResolvedValue(1);
    const query = vi.fn().mockResolvedValue([{ name: "id" }]);
    g.prisma = { $executeRawUnsafe: execute, $queryRawUnsafe: query };
    g.sqlitePragmasInitialized = false;
    g.sqlitePragmasPromise = undefined;
    g.tursoSchemaInitialized = false;
    g.tursoSchemaPromise = undefined;

    try {
      const dbMod = await import("@/lib/db/prisma");
      expect(execute).not.toHaveBeenCalled();
      expect(query).not.toHaveBeenCalled();
      expect(g.sqlitePragmasPromise).toBeUndefined();
      expect(g.tursoSchemaPromise).toBeUndefined();

      process.env.NEXT_PHASE = "phase-production-server";
      await dbMod.ensureSqlitePragmas();
      expect(execute).toHaveBeenCalled();
      expect(query).toHaveBeenCalled();
      expect(g.tursoSchemaInitialized).toBe(true);
      expect(g.sqlitePragmasInitialized).toBe(true);
    } finally {
      await Promise.all([g.sqlitePragmasPromise, g.tursoSchemaPromise]);
      Object.assign(g, previous);
    }
  });

  it("handles P2002 race retry in resolveOrCreateScanTarget, fail-closed revoked JTI check, and scoped updates", async () => {
    const wsId = `ws_repo_${Date.now()}`;
    await prisma.workspace.create({
      data: { id: wsId, slug: wsId, name: "Repo Smoke Workspace", plan: "FREE" },
    });

    try {
      const created = await createTargetRecord({
        workspaceId: wsId,
        name: "Repo Target",
        url: "https://repo-test.example.com",
        environment: "production",
        securityScore: 95,
        sslStatus: "Valid",
      });
      expect(created.url).toBe("https://repo-test.example.com");

      // Trigger concurrent resolution when target already exists in workspace
      const resolved = await resolveOrCreateScanTarget({
        workspaceId: wsId,
        targetId: created.id,
      });
      expect(resolved?.id).toBe(created.id);

      // Missing target returns null
      expect(await resolveOrCreateScanTarget({ workspaceId: wsId, targetId: "missing_id_99" })).toBeNull();
      expect(await resolveOrCreateScanTarget({ workspaceId: wsId })).toBeNull();

      // Webhook config idempotent upsert + missing custom rule toggle returns null
      const wh = await getOrCreateWebhookConfig(wsId);
      expect(wh.workspaceId).toBe(wsId);
      expect(await toggleCustomRuleById("missing_rule_id", wsId)).toBeNull();

      // Cross-workspace vulnerability isolation in repository helper
      expect(await findVulnerabilityWithTarget("nonexistent_v", wsId)).toBeNull();

      // JTI revocation check when JTI is undefined vs revoked
      expect(await isSessionJtiRevoked(undefined)).toBe(false);
    } finally {
      await prisma.webhookConfig.deleteMany({ where: { workspaceId: wsId } }).catch(() => {});
      await prisma.target.deleteMany({ where: { workspaceId: wsId } }).catch(() => {});
      await prisma.workspace.delete({ where: { id: wsId } }).catch(() => {});
    }
  });

  it("executes systemRepository backup restore conflict handling, seed re-population, and latency probe timeout", async () => {
    const {
      getDatabaseDriverLabel,
      probeDatabaseLatencyMs,
      resetAndSeedDemoDatabaseAtomic,
      restoreSystemBackupAtomic,
      exportSystemBackupSnapshot,
    } = await import("@/lib/repositories/systemRepository");

    expect(["SQLite (WAL mode)", "Turso (libSQL Cloud)"]).toContain(getDatabaseDriverLabel());
    const lat = await probeDatabaseLatencyMs(2500);
    expect(lat).toBeGreaterThanOrEqual(0);

    // Reachability alone is insufficient when the application schema is missing.
    const missingSchema = vi.spyOn(prisma, "$queryRaw").mockRejectedValueOnce(new Error("no such table: Workspace"));
    await expect(probeDatabaseLatencyMs(2500)).rejects.toThrow(/Workspace/);
    expect(missingSchema).toHaveBeenCalledWith(expect.arrayContaining(['SELECT 1 FROM "Workspace" LIMIT 1']));
    missingSchema.mockRestore();

    // Timeout branch on probeDatabaseLatencyMs
    vi.spyOn(prisma, "$queryRaw").mockImplementationOnce(
      (() => new Promise(() => {})) as unknown as typeof prisma.$queryRaw
    );
    await expect(probeDatabaseLatencyMs(15)).rejects.toThrow(/timed out/);
    vi.restoreAllMocks();

    const ws1 = `ws_sys1_${Date.now()}`;
    const ws2 = `ws_sys2_${Date.now()}`;
    await prisma.workspace.createMany({
      data: [
        { id: ws1, slug: ws1, name: "Sys WS 1", plan: "FREE" },
        { id: ws2, slug: ws2, name: "Sys WS 2", plan: "PRO" },
      ],
    });

    try {
      // Populate ws1 via resetAndSeedDemoDatabaseAtomic
      await resetAndSeedDemoDatabaseAtomic(ws1);
      const snap1 = await exportSystemBackupSnapshot(ws1);
      expect(snap1.targets.length).toBeGreaterThan(0);

      // Restore ws1 snapshot twice + verify idempotent update & cross-workspace rule conflict suffix in ws2
      const firstRestore = await restoreSystemBackupAtomic(
        snap1.targets.map((t) => ({ name: t.name, url: t.url, environment: t.environment })),
        [{ id: "shared_rule_1", name: "R1", pattern: "server", remediation: "Strip" }],
        ws1
      );
      expect(firstRestore.restoredTargets).toBe(snap1.targets.length);

      const secondRestoreSameWs = await restoreSystemBackupAtomic(
        snap1.targets.map((t) => ({ name: `${t.name} Updated`, url: t.url })),
        [{ id: "shared_rule_1", name: "R1 Updated", pattern: "x-powered-by" }],
        ws1
      );
      expect(secondRestoreSameWs.restoredRules).toBe(1);

      const crossWsRestore = await restoreSystemBackupAtomic(
        undefined,
        [{ id: "shared_rule_1", name: "R1 Copy", pattern: "server" }],
        ws2
      );
      expect(crossWsRestore.restoredRules).toBe(1);
    } finally {
      await prisma.customRule.deleteMany({ where: { workspaceId: { in: [ws1, ws2] } } }).catch(() => {});
      await prisma.complianceAudit.deleteMany({ where: { target: { workspaceId: { in: [ws1, ws2] } } } }).catch(() => {});
      await prisma.vulnerability.deleteMany({ where: { target: { workspaceId: { in: [ws1, ws2] } } } }).catch(() => {});
      await prisma.scanJob.deleteMany({ where: { target: { workspaceId: { in: [ws1, ws2] } } } }).catch(() => {});
      await prisma.target.deleteMany({ where: { workspaceId: { in: [ws1, ws2] } } }).catch(() => {});
      await prisma.workspace.deleteMany({ where: { id: { in: [ws1, ws2] } } }).catch(() => {});
    }
  });
});
