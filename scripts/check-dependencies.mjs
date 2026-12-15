import { createRequire } from "node:module";
import { inspect } from "node:util";

const require = createRequire(import.meta.url);

console.log(`Node ${process.version}; ${process.platform}/${process.arch}`);
console.log(`Package manager: ${process.env.npm_config_user_agent ?? "run npm -v to check"}`);

try {
  // Loading the actual configuration entry also loads Vite and its native bundler.
  // No application modules, database connections or test fixtures are loaded here.
  await import("vitest/config");
  console.log(`PASS: Vitest ${require("vitest/package.json").version} configuration and native bundler loaded.`);
} catch (error) {
  console.error("FAIL: the test toolchain could not load.");
  // Native loaders nest the original platform error underneath fallback errors.
  // The default console depth hides that cause as [Error]. Preserve the whole chain.
  console.error(inspect(error, { depth: null, colors: false }));
  console.error("Keep package-lock.json. Use the Node/npm versions in .nvmrc and package.json, then run npm ci --include=dev --include=optional.");
  console.error("If this still fails, share the complete doctor output. See docs/DEPENDENCY_RECOVERY.md.");
  process.exitCode = 1;
}
