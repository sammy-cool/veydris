import { BRAND } from "@/config/brand";
import { PUBLIC_PAGES, publicMetadata } from "@/config/discovery";

export const metadata = publicMetadata(PUBLIC_PAGES.scanning);

export default function SecurityScanningPage() {
  return (
    <>
      <h1>Security scanning with Veydris</h1>
      <p>Use dynamic application security testing (DAST) for a running web application, static application security testing (SAST) for source code, and software bill of materials (SBOM) auditing for dependencies. These approaches address different risks and complement each other.</p>
      <section>
        <h2>Dynamic web scanning (DAST)</h2>
        <p>From the console, add an authorized target and choose a scan profile. Veydris can inspect HTTP security headers, CORS behavior, sensitive exposures and other heuristic indicators. The scan lifecycle distinguishes queued, running, completed and failed jobs. Review the actual job status and findings rather than assuming that a queued request or interrupted scan completed.</p>
        <p>Restrict assessment scope to systems you own or have explicit permission to test. Use synthetic or isolated targets for demonstrations. Do not interpret sample scores as live security posture.</p>
      </section>
      <section>
        <h2>Static code analysis (SAST)</h2>
        <p>Use the code-analysis console or local CLI to review source for rule-based and syntax-tree-based security issues. The CLI can also detect secrets and export findings in SARIF format for review in CI. For an authorized repository checkout with dependencies installed:</p>
        <pre><code>{"node bin/veydris.mjs sast --dir src --format sarif --output veydris.sarif --fail-on BLOCKER"}</code></pre>
        <p>A severity threshold is a policy decision, not proof that lower-severity findings are safe. Review flagged locations and avoid committing generated reports containing sensitive repository details.</p>
      </section>
      <section>
        <h2>Dependency and SBOM auditing</h2>
        <p>The supply-chain console accepts supported manifests for npm, Python and Go, produces CycloneDX SBOMs, and can match dependency information against advisory sources including OSV and CISA KEV where configured or available. Inventory completeness and advisory freshness affect the results.</p>
      </section>
      <section>
        <h2>Versioned references and limitations</h2>
        <p>The scanner retains legacy OWASP Top 10:2021 category labels. The <a href="https://top10.owasp.org/2025/0x00_2025-Introduction/">current OWASP Top 10:2025</a> reorganizes these categories, including software supply chain failures and injection. Do not interpret legacy IDs as a complete 2025 assessment. Review the implementation and validate findings separately.</p>
        <p>Dependency results depend on manifest completeness and advisory source availability. Review the <a href="https://google.github.io/osv.dev/api/">OSV API documentation</a> and the <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog">CISA KEV catalog</a> for their scope.</p>
      </section>
      <section>
        <h2>From finding to verified remediation</h2>
        <ol>
          <li>Review the evidence and affected target or source location.</li>
          <li>Assess the severity and business impact in context; check for false positives.</li>
          <li>Review suggested code changes or WAF rules before applying them in the target environment.</li>
          <li>Test the change, run the relevant assessment again, and update the finding status based on evidence.</li>
        </ol>
        <p>Veydris can assist with triage and proposed remediation. It does not guarantee vulnerability elimination, deploy a verified patch on your behalf, or certify compliance.</p>
      </section>
      <section>
        <h2>Implementation and scope</h2>
        <p>Review the <a href={`${BRAND.githubRepoUrl}#key-capabilities`}>capability reference</a> and <a href={`${BRAND.githubRepoUrl}/tree/main/src/lib/scanner`}>scanner source</a> for the implemented checks. See the <a href="/api/docs">OpenAPI specification</a> for automation contracts.</p>
      </section>
    </>
  );
}
