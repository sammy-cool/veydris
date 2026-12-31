import { LocalLaunchCheck } from "@/components/stress/LocalLaunchCheck";
import { TrafficWalkthrough } from "@/components/stress/TrafficWalkthrough";
import { BRAND } from "@/config/brand";
import { PUBLIC_PAGES, publicMetadata } from "@/config/discovery";

export const metadata = publicMetadata(PUBLIC_PAGES.performance);

export default function PerformanceEvidencePage() {
  return (
    <>
      <h1>Launch readiness and performance evidence</h1>
      <p>Veydris helps engineering teams plan demand and evaluate supplied test observations. The web console does not run active load tests, verify the provenance of imported measurements or approve releases.</p>
      <LocalLaunchCheck />
      <TrafficWalkthrough />
      <section>
        <h2>1. Define the release and workload</h2>
        <p>Record the revision, environment and workload. Estimate peak visits per minute, requests per visit and headroom. The planned request rate is peak visits multiplied by requests per visit and headroom, divided by 60. This is a demand assumption, not measured capacity.</p>
      </section>
      <section>
        <h2>2. Review measured results</h2>
        <p>Use results from an authorized test environment. Import a supported k6 summary or review manual observations against selected throughput, P95 latency, success and duration objectives. Unknown dropped work or application-check outcomes prevent a complete passing assessment; known failures take precedence.</p>
        <p>See the official <a href="https://grafana.com/docs/k6/latest/using-k6/thresholds/">k6 threshold guide</a> and <a href="https://grafana.com/docs/k6/latest/using-k6/checks/">application check documentation</a>.</p>
      </section>
      <section>
        <h2>3. Compare and investigate</h2>
        <p>Compare baseline and candidate observations with matching workload context. Review recorded k6 timelines and supplied Prometheus resource series using the same release scope and latency objective. Resource correlations are investigation leads, not proof of causation.</p>
      </section>
      <section>
        <h2>4. Capture an engineering review</h2>
        <p>Capture scenario, regression, infrastructure and independent security evidence for the same release scope. Recapture affected evidence after changes. Export the review with remaining blockers. A selected-criteria result does not establish an SLA, maximum capacity, verified security or release approval.</p>
        <p>See the <a href={`${BRAND.githubRepoUrl}/blob/main/docs/PRODUCT-EVIDENCE.md`}>detailed evidence contract</a> and <a href={`${BRAND.githubRepoUrl}/blob/main/docs/RELEASE-ASSURANCE.md`}>release assurance ledger</a>.</p>
      </section>
    </>
  );
}
