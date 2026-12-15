# Dependency recovery

## Supported development tools

The tested baseline is Node.js **24.24.0 LTS** with **npm 11.21.3**. `.nvmrc` selects that Node release, and GitHub Actions reads the same file. `engines` documents the supported ranges; `devEngines` rejects older development tools before npm installation or script execution. Future compatible Node 24 and npm 11 releases are allowed.

Node 24.0.0 satisfies the previous patch's declared engine ranges. The newer baseline includes current Node security fixes and a corrected npm resolver; the version change alone does not establish the cause of a Windows DLL loading failure.

Check both executables after changing Node versions:

```bash
node -p "JSON.stringify({node:process.version,platform:process.platform,arch:process.arch,executable:process.execPath})"
npm -v
```

If you use NVM for Windows, install and select `24.24.0` with `nvm install 24.24.0` and `nvm use 24.24.0`. Otherwise use the [official Node download for 24.24.0](https://nodejs.org/en/download/archive/v24.24.0) matching your machine's architecture. Its bundled npm version is 11.21.3. Reopen the terminal after installing. If npm still reports an older version, inspect `where.exe node` and `where.exe npm` for a stale installation earlier on PATH.

## What the reported errors mean

| Error | Meaning and next step |
| --- | --- |
| `EBADENGINE` on Node 22 | The checkout requires Node 24. Select the supported tools before installing. |
| `Cannot find native binding` from Rolldown | A platform package did not load. A later missing WASM fallback does not identify the original error. Run the dependency doctor after a clean installation. |
| `npm ci` reports `EUSAGE` after deleting the lockfile | `ci` requires an existing, matching lockfile. Restore the verified lockfile before retrying. |
| `Cannot read properties of null (reading 'edgesOut')` | npm's dependency resolver crashed. The patch-09 manifest and a smaller Vitest-only manifest reproduce this with npm 10.9.9; npm 11.21.3 resolves both. The supplied user log did not show npm's version after the Node switch, so that later version remains unconfirmed. |

The verified patch-09 lockfile already contains Rolldown's Windows x64 and ARM64 packages. Its WASM package is restricted to `cpu: wasm32`, so its absence on an ordinary Windows installation is expected. A missing package and a Windows DLL that cannot initialize require different repairs; the doctor preserves the full underlying error.

## Restore the lockfile safely

Keep `package-lock.json` with the source changes that produced it. If patches were applied locally without committing them, `git restore package-lock.json` may restore an older dependency graph. Use the supplied recovery copy for that exact patch state instead.

The patch-10 recovery ZIP contains the complete **patch-09** lockfile and the incremental patch from 09 to 10. From the project root, extract the ZIP, restore that lockfile, then check and apply the patch:

```bash
unzip veydris-prelaunch-10-recovery.zip
cp veydris-prelaunch-10-recovery/package-lock.prelaunch-09.json package-lock.json
git apply --check veydris-prelaunch-10-recovery/veydris-prelaunch-10.patch &&
git apply veydris-prelaunch-10-recovery/veydris-prelaunch-10.patch
```

Run these commands once, on top of patch 09. If the patch check reports a conflict, stop there and retain your current source files. Do not reset the checkout or force the patch. This patch also updates the restored lockfile's root engine metadata; dependency versions, integrity hashes and platform entries remain unchanged.

If downloading files separately, restore the same recovery lockfile first and then apply the incremental patch from its saved location.

## Clean installation and diagnosis

After selecting the supported Node and npm versions and applying the recovery:

```bash
npm ci --include=dev --include=optional && npm run doctor
```

`npm ci` removes an existing `node_modules` itself. Explicit inclusion installs development tools and eligible optional platform packages even when an npm omit setting would otherwise exclude them. It does not force incompatible platform packages onto the machine.

The doctor imports `vitest/config`, which loads the installed Vite/native bundler path. It does not import application modules, generate Prisma Client, open a database or start the test suite. Success proves that this toolchain can load on the current machine; it is not a test-suite result.

On failure, retain the complete output, including every nested `cause` and `code`:

- `MODULE_NOT_FOUND` identifies a missing package or binary. Check the exact named package and the installation log.
- `ERR_DLOPEN_FAILED` means Windows found a binary but could not load it. Use its full native error to investigate the runtime or binary failure. Repeatedly deleting the lockfile cannot diagnose that condition.
- `EBADDEVENGINES` identifies an unsupported Node or npm version before dependency resolution begins.

Do not install a random WASM fallback, suppress peer checks, delete the lockfile again, or run `npm audit fix --force` as a repair for these errors. None of those actions establishes why the original Windows binding failed.

## Verify against a disposable local database

The following block is for **Git Bash**, as used in the reported log. It overrides remote database settings in a subshell and keeps them out of subsequent terminal commands. The SQLite file `prisma/verification-recovery.db` is reserved for these tests; choose a different unused filename if that file already holds data you need.

```bash
(
  export TURSO_DATABASE_URL='' TURSO_AUTH_TOKEN='' TURSO_TOKEN=''
  export DATABASE_URL='file:./verification-recovery.db'
  npm run db:push &&
  npx --no-install playwright install chromium &&
  npm run verify:all
)
```

Prisma 7 does not generate its client automatically during `db push`. The `verify` script now runs `prisma generate` before the tests; standalone test commands still need an already generated client. `db:push` above creates the local test schema explicitly. No demo seeding is required.

The normal verification pipeline reports coverage. The separate `npm run test:coverage:release` command enforces all four 100% thresholds; do not equate a green normal verification run with 100% coverage. Browser installation, actual E2E results and SonarQube Server results must also be reported separately.

## References

- [npm ci: lockfile requirement and include/omit behavior](https://docs.npmjs.com/cli/v11/commands/npm-ci/)
- [npm package.json: devEngines](https://docs.npmjs.com/cli/v11/configuring-npm/package-json/#devengines)
- [npm's detached peer-node resolver fix](https://github.com/npm/cli/pull/8448)
- [npm issue reporting the edgesOut crash](https://github.com/npm/cli/issues/9787)
- [Node 24.24.0 security release](https://nodejs.org/en/blog/release/v24.24.0)
- [Rolldown platform support](https://rolldown.rs/guide/getting-started#platform-support)
