import Link from "next/link";
import { BRAND } from "@/config/brand";
import { PUBLIC_PAGES, publicMetadata } from "@/config/discovery";

export const metadata = publicMetadata(PUBLIC_PAGES.docs);

export default function DocsPage() {
  return (
    <>
      <h1>Veydris documentation</h1>
      <p>Veydris is an MIT-licensed, self-hostable application security console for developers and security teams. It combines dynamic web scanning, static source-code analysis, secret detection, dependency auditing and finding management. The source code is available on <a href={BRAND.githubRepoUrl}>GitHub</a>.</p>
      <section>
        <h2>Choose your workflow</h2>
        <p><Link href={PUBLIC_PAGES.hosting.path}>Self-host Veydris</Link> to configure storage, secrets and team registration on infrastructure you control.</p>
        <p><Link href={PUBLIC_PAGES.scanning.path}>Run a security assessment</Link> to understand the differences between DAST, SAST and SBOM auditing, review evidence, and track remediation.</p>
      </section>
      <section>
        <h2>API and automation</h2>
        <p>The REST API uses session authentication or supported API keys. Use the <a href="/api/docs">OpenAPI JSON specification</a> for endpoint contracts. The CLI supports code analysis and dynamic scans from a local checkout. The <a href={`${BRAND.githubRepoUrl}#drop-in-github-code-scanning-sarif-v210`}>repository guide</a> documents SARIF exports for CI.</p>
      </section>
      <section>
        <h2>What Veydris does not guarantee</h2>
        <p>Automated checks do not replace a manual security assessment. A clean scan is not evidence that an application has no vulnerabilities; compliance mappings are not certifications. Hosting and external service costs are separate from the software license.</p>
      </section>
    </>
  );
}
