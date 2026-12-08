import { PrismaClient } from "@prisma/client";
import { PrismaLibSql } from "@prisma/adapter-libsql";
import {
  TURSO_COLUMN_MIGRATIONS,
  TURSO_INDEX_STATEMENTS,
  TURSO_MIGRATED_TABLES,
  TURSO_TABLE_STATEMENTS,
} from "./tursoSchemaDdl";

const globalForPrisma = globalThis as unknown as {
  prisma: PrismaClient | undefined;
  sqlitePragmasInitialized?: boolean;
  tursoSchemaInitialized?: boolean;
  tursoSchemaPromise?: Promise<void>;
};

export function getTursoConfig(): { url: string; authToken?: string } | null {
  const rawTurso = process.env.TURSO_DATABASE_URL?.trim();
  const rawDb = process.env.DATABASE_URL?.trim();
  const tursoUrl =
    rawTurso ||
    (rawDb && (rawDb.startsWith("libsql://") || rawDb.startsWith("https://"))
      ? rawDb
      : undefined);

  if (!tursoUrl) return null;

  try {
    const parsed = new URL(tursoUrl);
    if (!["libsql:", "https:", "http:", "wss:", "ws:"].includes(parsed.protocol)) {
      console.warn("[DB] Ignoring invalid Turso URL scheme:", parsed.protocol);
      return null;
    }
  } catch {
    console.warn("[DB] Ignoring malformed Turso URL value.");
    return null;
  }

  const authToken = (process.env.TURSO_AUTH_TOKEN || process.env.TURSO_TOKEN)?.trim();
  return { url: tursoUrl, authToken: authToken || undefined };
}

export function isTursoActive(): boolean {
  return getTursoConfig() !== null;
}

function createPrismaClient(): PrismaClient {
  const turso = getTursoConfig();
  const logConfig = process.env.NODE_ENV === "development" ? ["warn", "error"] : ["error"];

  if (turso) {
    const adapter = new PrismaLibSql({
      url: turso.url,
      authToken: turso.authToken,
    });
    return new PrismaClient({
      adapter,
      log: logConfig as ("warn" | "error")[],
    });
  }

  return new PrismaClient({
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

/**
 * Configure SQLite PRAGMAs for high-concurrency access without database lock errors:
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

  try {
    // In Prisma SQLite, PRAGMAs that return values (like journal_mode) require $queryRawUnsafe
    await prisma.$queryRawUnsafe("PRAGMA journal_mode = WAL;");
    await prisma.$queryRawUnsafe("PRAGMA busy_timeout = 5000;");
    await prisma.$queryRawUnsafe("PRAGMA synchronous = NORMAL;");
    globalForPrisma.sqlitePragmasInitialized = true;
  } catch (err: unknown) {
    console.warn("[DB] SQLite PRAGMA initialization notice:", (err as Error)?.message ?? err);
  }
}

// Automatically initiate WAL PRAGMAs or Turso schema synchronization
ensureSqlitePragmas().catch((err: unknown) => {
  console.warn("[DB] Startup DB initialization notice:", (err as Error)?.message ?? err);
});

