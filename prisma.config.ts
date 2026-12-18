import { existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig } from "prisma/config";
import { getPrismaCliDatabaseUrl } from "./src/lib/db/connection.mjs";
import { assertVerificationEnvironment } from "./scripts/verification-environment.mjs";

const projectRoot = path.dirname(fileURLToPath(import.meta.url));
const envFile = path.join(projectRoot, ".env");
if (process.env.VEYDRIS_VERIFICATION_DIR) assertVerificationEnvironment();
else if (existsSync(envFile)) process.loadEnvFile(envFile);

export default defineConfig({
  schema: path.join(projectRoot, "prisma/schema.prisma"),
  migrations: {
    path: path.join(projectRoot, "prisma/migrations"),
    seed: "node --env-file-if-exists=.env scripts/seed.mjs --bootstrap",
  },
  // Remote schema synchronization belongs to db:sync, not local Prisma DB commands.
  datasource: { url: getPrismaCliDatabaseUrl(process.env, projectRoot) },
});
