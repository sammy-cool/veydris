import { PrismaClient } from "@prisma/client";

const globalForPrisma = globalThis as unknown as {
  prisma: PrismaClient | undefined;
  sqlitePragmasInitialized?: boolean;
};

export const prisma =
  globalForPrisma.prisma ??
  new PrismaClient({
    log: process.env.NODE_ENV === "development" ? ["warn", "error"] : ["error"],
  });

if (process.env.NODE_ENV !== "production") {
  globalForPrisma.prisma = prisma;
}

/**
 * Configure SQLite PRAGMAs for high-concurrency access without database lock errors:
 * - WAL (Write-Ahead Logging): allows simultaneous readers and writers.
 * - busy_timeout = 5000: retries for up to 5s instead of throwing SQLITE_BUSY immediately.
 * - synchronous = NORMAL: safe and much faster disk flush in WAL mode.
 */
export async function ensureSqlitePragmas(): Promise<void> {
  if (globalForPrisma.sqlitePragmasInitialized) return;
  try {
    // In Prisma SQLite, PRAGMAs that return values (like journal_mode) require $queryRawUnsafe
    await prisma.$queryRawUnsafe("PRAGMA journal_mode = WAL;");
    await prisma.$queryRawUnsafe("PRAGMA busy_timeout = 5000;");
    await prisma.$queryRawUnsafe("PRAGMA synchronous = NORMAL;");
    globalForPrisma.sqlitePragmasInitialized = true;
  } catch {
    // Non-fatal if unsupported or already configured
  }
}

// Automatically initiate WAL PRAGMAs
ensureSqlitePragmas().catch(() => {});

