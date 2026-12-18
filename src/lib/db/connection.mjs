// @ts-check
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const remoteProtocols = new Set(["libsql:", "https:", "http:", "wss:", "ws:"]);

/** @param {string} value */
function parseRemoteUrl(value) {
  try {
    const url = new URL(value);
    if (remoteProtocols.has(url.protocol) && url.hostname &&
        value.startsWith(`${url.protocol}//`) && !value.startsWith(`${url.protocol}///`) &&
        !/[\s\\]/.test(value) && !url.username && !url.password &&
        !url.search && !url.hash) return url;
  } catch {
    // Never include a configured URL (which may contain credentials) in errors.
  }
  throw new Error("Invalid remote database URL. Use libsql:// or a supported HTTP/WebSocket endpoint without credentials, query or fragment.");
}

/** @param {Partial<NodeJS.ProcessEnv>} [env] */
export function getTursoConfig(env = process.env) {
  const remote = env.TURSO_DATABASE_URL?.trim();
  const database = env.DATABASE_URL?.trim();
  const authToken = env.TURSO_AUTH_TOKEN?.trim() || env.TURSO_TOKEN?.trim();
  // A non-file DATABASE_URL expresses remote intent, even if malformed.
  const url = remote || (database && !database.startsWith("file:") ? database : undefined);
  if (!url) {
    if (authToken) throw new Error("Remote database token supplied without a remote database URL.");
    return null;
  }
  const parsed = parseRemoteUrl(url);
  if (env.NODE_ENV === "production") {
    if (parsed.protocol === "http:" || parsed.protocol === "ws:") {
      throw new Error("Production remote database connections require TLS.");
    }
    if (!authToken) throw new Error("Production remote database requires TURSO_AUTH_TOKEN (or TURSO_TOKEN).");
  }
  return { url, authToken: authToken || undefined };
}

/** @param {Partial<NodeJS.ProcessEnv>} env */
function assertLocalConfiguration(env) {
  if (env.VEYDRIS_REQUIRE_REMOTE_DB === "true") {
    throw new Error("This deployment requires a remote database URL and credentials.");
  }
  if (env.NODE_ENV === "production" && !env.DATABASE_URL?.trim()) {
    throw new Error("Production database must be explicitly configured with DATABASE_URL or TURSO_DATABASE_URL.");
  }
}

/**
 * @param {Partial<NodeJS.ProcessEnv>} env
 * @param {string} projectRoot
 */
function getSqliteDatabasePath(env, projectRoot) {
  assertLocalConfiguration(env);
  const databaseUrl = env.DATABASE_URL?.trim() || "file:./dev.db";
  if (!databaseUrl.startsWith("file:") || !databaseUrl.slice(5).trim() ||
      databaseUrl === "file::memory:" || databaseUrl.includes("?") || databaseUrl.includes("#")) {
    throw new Error("Invalid SQLite database URL. Configure a file: path without query or fragment.");
  }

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
  if (getTursoConfig(env)) throw new Error("Local Prisma database commands cannot target remote storage. Use npm run db:sync.");
  return `file:${getSqliteDatabasePath(env, projectRoot)}`;
}

/**
 * Prisma generate does not require a datasource. An empty URL prevents ordinary
 * Prisma database commands from silently opening local storage in remote mode.
 * @param {Partial<NodeJS.ProcessEnv>} [env]
 * @param {string} [projectRoot]
 */
export function getPrismaCliDatabaseUrl(env = process.env, projectRoot = env.VEYDRIS_PROJECT_ROOT?.trim() || process.cwd()) {
  if (getTursoConfig(env)) return "";
  if (env.VEYDRIS_REQUIRE_REMOTE_DB === "true" || (env.NODE_ENV === "production" && !env.DATABASE_URL?.trim())) return "";
  return getSqliteDatabaseUrl(env, projectRoot);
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
