import { BRAND } from "@/config/brand";
import { PUBLIC_PAGES, publicMetadata } from "@/config/discovery";

export const metadata = publicMetadata(PUBLIC_PAGES.hosting);

export default function SelfHostingPage() {
  return (
    <>
      <h1>Self-host Veydris</h1>
      <p>Run the application with local SQLite on a persistent disk, or use remote libSQL storage for hosted deployments. Start on a private instance, configure secrets and access policies, then verify the deployment before making it public.</p>
      <section>
        <h2>1. Run from a source checkout</h2>
        <p>Use the Node and npm versions specified in the repository. For the current baseline, use Node 24.24.0 and npm 11.21.3. The following commands assume a fresh local database and no remote database credentials.</p>
        <pre><code>{`git clone ${BRAND.githubRepoUrl}.git\ncd veydris\nnpm ci\nnpm run db:push\nnpx prisma generate\nnpm run dev`}</code></pre>
        <p>Open <code>http://localhost:3000</code>. The default seed bootstraps workspace metadata. Destructive demo resets are paused, and synthetic database fixtures are restricted to isolated verification databases. Use explicitly labelled simulations for sample observations. See the <a href={`${BRAND.githubRepoUrl}#quickstart-local-development`}>complete local setup guide</a>.</p>
      </section>
      <section>
        <h2>2. Docker and persistent storage</h2>
        <p>Build from the source revision you intend to deploy. Use a named volume mounted at <code>/app/data</code> and set <code>DATABASE_URL</code> to <code>file:/app/data/veydris.db</code>. Configure an environment file outside version control with independent, securely generated session and encryption secrets. Bind the service to loopback while setting it up.</p>
        <p>The <a href={`${BRAND.githubRepoUrl}#quickstart-docker`}>Docker quickstart</a> contains the full build and run commands. Use a public release image only when the desired release is published. Back up the database before changes.</p>
      </section>
      <section>
        <h2>3. Configure production</h2>
        <p>Set <code>SESSION_SECRET</code> and a separate <code>ENCRYPTION_KEY</code>. For remote libSQL set <code>VEYDRIS_REQUIRE_REMOTE_DB=true</code> and configure <code>TURSO_DATABASE_URL</code> and <code>TURSO_AUTH_TOKEN</code>. Set <code>NEXT_PUBLIC_APP_URL</code> to the actual public HTTPS origin before building. In private invite-only mode, set <code>ALLOW_PUBLIC_REGISTRATION=false</code> and register the first workspace owner before exposing the instance.</p>
        <p>For Render, the <a href={`${BRAND.githubRepoUrl}#hosted-deployment-render--turso`}>hosted deployment guide</a> documents the build, explicit database synchronization and start commands. Hosting may sleep or restart; persistent storage and backups remain important. Disable optional Sentinel browser telemetry with <code>NEXT_PUBLIC_SENTINEL_ENABLED=false</code> if you do not want it.</p>
      </section>
      <section>
        <h2>4. Verify before exposing the service</h2>
        <p>Check <code>/api/health?strict=true</code> for database readiness and run the repository smoke-test script against your HTTPS deployment. Test registration, authentication, workspace access and a sample simulation using a disposable test environment. Live scans are paused. Run <code>npm run verify:release</code> in the supported toolchain and review the release assurance ledger. A healthy endpoint alone does not establish security or availability.</p>
        <p><a href={`${BRAND.githubRepoUrl}/blob/main/.env.example`}>Environment reference</a> · <a href={`${BRAND.githubRepoUrl}#verification--quality-gates`}>Verification commands</a></p>
      </section>
    </>
  );
}
