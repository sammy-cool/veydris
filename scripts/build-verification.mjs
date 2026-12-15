import { spawn } from "node:child_process";

const npmCli = process.env.npm_execpath;
if (!npmCli) {
  console.error("Run this script with npm run build:verification.");
  process.exitCode = 1;
} else {
  // Invoke npm's JavaScript entry point without a platform-specific shell.
  const build = spawn(process.execPath, [npmCli, "run", "build"], {
    stdio: "inherit",
    env: {
      ...process.env,
      NEXT_PUBLIC_SENTINEL_ENABLED: "false",
      TURSO_DATABASE_URL: "",
      TURSO_AUTH_TOKEN: "",
      TURSO_TOKEN: "",
      DATABASE_URL: process.env.DATABASE_URL?.startsWith("file:")
        ? process.env.DATABASE_URL
        : "file:./dev.db",
    },
  });
  const forwardInterrupt = () => build.kill("SIGINT");
  const forwardTermination = () => build.kill("SIGTERM");
  process.once("SIGINT", forwardInterrupt);
  process.once("SIGTERM", forwardTermination);
  build.once("error", (error) => {
    console.error(`Unable to start the verification build: ${error.message}`);
    process.exitCode = 1;
  });
  build.once("close", (code) => {
    process.removeListener("SIGINT", forwardInterrupt);
    process.removeListener("SIGTERM", forwardTermination);
    process.exitCode = code ?? 1;
  });
}
