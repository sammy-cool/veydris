// @ts-check
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

/** @param {Partial<NodeJS.ProcessEnv>} [env] */
export function getTursoConfig(env = process.env) {
  const rawTurso = env.TURSO_DATABASE_URL?.trim();
  const rawDb = env.DATABASE_URL?.trim();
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

  const authToken = (env.TURSO_AUTH_TOKEN || env.TURSO_TOKEN)?.trim();
  return { url: tursoUrl, authToken: authToken || undefined };
}

/**
 * @param {Partial<NodeJS.ProcessEnv>} env
 * @param {string} projectRoot
 */
function getSqliteDatabasePath(env, projectRoot) {
  const configured = env.DATABASE_URL?.trim();
  const databaseUrl = configured?.startsWith("file:") ? configured : "file:./dev.db";

  if (databaseUrl.startsWith("file://")) return fileURLToPath(databaseUrl);

  const databasePath = databaseUrl.slice("file:".length);
  return path.resolve(projectRoot, "prisma", databasePath);
}

/**
 * Prisma CLI strips the file: prefix and opens a native filesystem path.
 * Relative paths retain the schema-directory base used by Prisma 6.
 * @param {Partial<NodeJS.ProcessEnv>} [env]
 * @param {string} [projectRoot]
 */
export function getSqliteDatabaseUrl(
  env = process.env,
  projectRoot = env.VEYDRIS_PROJECT_ROOT?.trim() || process.cwd(),
) {
  return `file:${getSqliteDatabasePath(env, projectRoot)}`;
}

/**
 * libSQL passes the URI path to its native driver. A leading slash before a
 * Windows drive letter would turn D:/... into an invalid /D:/... filename.
 * @param {string} databaseUrl
 */
export function toLibSqlFileUrl(databaseUrl) {
  return databaseUrl.replace(/^file:\/\/\/([a-z]:\/)/i, "file:$1");
}

/**
 * Local databases written by Prisma's native driver store dates as epoch milliseconds.
 * Existing Turso connections keep their libSQL adapter's timestamp representation.
 * @param {Partial<NodeJS.ProcessEnv>} [env]
 * @param {string} [projectRoot]
 * @returns {{ config: { url: string, authToken?: string }, options?: { timestampFormat: "unixepoch-ms" } }}
 */
export function getDatabaseConnection(
  env = process.env,
  projectRoot = env.VEYDRIS_PROJECT_ROOT?.trim() || process.cwd(),
) {
  const turso = getTursoConfig(env);
  return turso
    ? { config: turso }
    : {
        config: { url: toLibSqlFileUrl(pathToFileURL(getSqliteDatabasePath(env, projectRoot)).href) },
        options: { timestampFormat: "unixepoch-ms" },
      };
}
