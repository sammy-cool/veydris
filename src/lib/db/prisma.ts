import { PrismaClient } from "@prisma/client";
import { PrismaLibSql } from "@prisma/adapter-libsql";
import { getDatabaseConnection, getTursoConfig } from "./connection.mjs";
import {
  TURSO_COLUMN_MIGRATIONS,
  TURSO_INDEX_STATEMENTS,
  TURSO_MIGRATED_TABLES,
  TURSO_TABLE_STATEMENTS,
} from "./tursoSchemaDdl";

const globalForPrisma = globalThis as unknown as {
  prisma: PrismaClient | undefined;
  sqlitePragmasInitialized?: boolean;
  sqlitePragmasPromise?: Promise<void>;
  tursoSchemaInitialized?: boolean;
  tursoSchemaPromise?: Promise<void>;
};

export { getTursoConfig } from "./connection.mjs";

export function isTursoActive(): boolean {
  return getTursoConfig() !== null;
}

function createPrismaClient(): PrismaClient {
  const connection = getDatabaseConnection();
  const logConfig = process.env.NODE_ENV === "development" ? ["warn", "error"] : ["error"];
  const adapter = connection.options
    ? new PrismaLibSql(connection.config, connection.options)
    : new PrismaLibSql(connection.config);

  return new PrismaClient({
    adapter,
    log: logConfig as ("warn" | "error")[],
  });
}

export const prisma = globalForPrisma.prisma ?? createPrismaClient();

// Persist single shared PrismaClient across Next.js App Router route chunks in all environments
globalForPrisma.prisma = prisma;

/**
 * Automatically provision and migrate idempotent DDL statements (tables + indexes)
 * on fresh or existing Turso databases.
 */
export async function ensureTursoSchema(): Promise<void> {
  if (globalForPrisma.tursoSchemaInitialized || !isTursoActive()) return;

  const g = globalForPrisma as typeof globalForPrisma & { tursoSchemaPromise?: Promise<void> };
  if (!g.tursoSchemaPromise) {
    g.tursoSchemaPromise = (async () => {
      try {
        for (const statement of TURSO_TABLE_STATEMENTS) {
          await prisma.$executeRawUnsafe(statement);
        }

        // Safely add new columns to pre-existing Turso tables without data loss
        const colsByTable: Record<string, Set<string>> = {};
        for (const table of TURSO_MIGRATED_TABLES) {
          const tableCols = await prisma.$queryRawUnsafe<Array<{ name: string }>>(
            `PRAGMA table_info("${table}");`
          );
          colsByTable[table] = new Set((tableCols || []).map((c) => c.name));
        }

        for (const migration of TURSO_COLUMN_MIGRATIONS) {
          const existingCols = colsByTable[migration.table];
          if (existingCols && !existingCols.has(migration.column)) {
            await prisma.$executeRawUnsafe(migration.ddl);
          }
        }

        for (const indexStmt of TURSO_INDEX_STATEMENTS) {
          await prisma.$executeRawUnsafe(indexStmt);
        }

        globalForPrisma.tursoSchemaInitialized = true;
      } catch (err: unknown) {
        console.warn("[DB] Turso schema sync notice:", (err as Error).message);
      } finally {
        g.tursoSchemaPromise = undefined;
      }
    })();
  }
  await g.tursoSchemaPromise;
}

async function initializeSqlitePragmas(): Promise<void> {
  try {
    // Install the wait policy before WAL changes compete with other processes.
    await prisma.$queryRawUnsafe("PRAGMA busy_timeout = 5000;");
    await prisma.$queryRawUnsafe("PRAGMA journal_mode = WAL;");
    await prisma.$queryRawUnsafe("PRAGMA synchronous = NORMAL;");
    globalForPrisma.sqlitePragmasInitialized = true;
  } catch (err: unknown) {
    console.warn("[DB] SQLite PRAGMA initialization notice:", (err as Error)?.message ?? err);
  }
}

/**
 * Configure SQLite PRAGMAs for concurrent access:
 * - WAL (Write-Ahead Logging): allows simultaneous readers and writers.
 * - busy_timeout = 5000: retries for up to 5s instead of throwing SQLITE_BUSY immediately.
 * - synchronous = NORMAL: safe and much faster disk flush in WAL mode.
 * Automatically bypassed when connected to remote Turso libSQL.
 */
export async function ensureSqlitePragmas(): Promise<void> {
  if (globalForPrisma.sqlitePragmasInitialized) return;

  if (isTursoActive()) {
    await ensureTursoSchema();
    globalForPrisma.sqlitePragmasInitialized = Boolean(globalForPrisma.tursoSchemaInitialized);
    return;
  }

  const initialization = globalForPrisma.sqlitePragmasPromise ?? initializeSqlitePragmas();
  globalForPrisma.sqlitePragmasPromise = initialization;
  try {
    await initialization;
  } finally {
    if (globalForPrisma.sqlitePragmasPromise === initialization) {
      globalForPrisma.sqlitePragmasPromise = undefined;
    }
  }
}

// Deployment synchronizes the database only after the production build succeeds.
if (process.env.NEXT_PHASE !== "phase-production-build") {
  ensureSqlitePragmas().catch((err: unknown) => {
    console.warn("[DB] Startup DB initialization notice:", (err as Error)?.message ?? err);
  });
}

