import { describe, it, expect } from "vitest";
import { createSignedSessionToken } from "@/lib/auth/sessionToken";
import {
  auditSupplyChain,
  extractGoComponents,
  extractPypiComponents,
} from "@/lib/scanner/sbomSupplyChainEngine";
import { buildWebhookRequestBody, WebhookPayload } from "@/lib/notifications/webhookDispatcher";
import { POST as supplyChainPost } from "@/app/api/supply-chain/route";

describe("v1.1.0 Features: Polyglot SBOM (PyPI/Go) & Native Slack/Discord Alerts", () => {
  it("parses Python requirements.txt, detects CVEs, and generates CycloneDX pkg:pypi PURLs", async () => {
    const reqTxt = `
# Production Python deps
urllib3==1.26.15
PyYAML==5.3.1
cryptography>=39.0.0
-r base.txt
`;
    const comps = extractPypiComponents(reqTxt);
    expect(comps.length).toBe(3);
    expect(comps.some((c) => c.purl === "pkg:pypi/pyyaml@5.3.1")).toBe(true);

    const audit = await auditSupplyChain({
      ecosystem: "pypi",
      rawManifestText: reqTxt,
      projectName: "python-api",
    });
    expect(audit.summary.owaspA06Status).toBe("FAIL");
    expect(audit.vulnerabilities.some((v) => v.cveId === "CVE-2020-14343")).toBe(true);
    expect(audit.vulnerabilities.some((v) => v.upgradeCommand.startsWith("pip install"))).toBe(true);
    expect(audit.cyclonedxSbom.components[0].purl).toMatch(/^pkg:pypi\//);
  });

  it("parses Go go.mod, detects CVEs, and generates CycloneDX pkg:golang PURLs via API", async () => {
    const goMod = `
module github.com/acme/gateway

go 1.21

require (
\tgolang.org/x/net v0.15.0
\tgolang.org/x/crypto v0.14.0 // indirect
)
`;
    const comps = extractGoComponents(goMod);
    expect(comps.length).toBe(2);
    expect(comps.find((c) => c.name === "golang.org/x/crypto")?.direct).toBe(false);

    const token = await createSignedSessionToken({ email: "op@veydris.test", role: "OPERATOR" });
    const res = await supplyChainPost(
      new Request("http://localhost/api/supply-chain", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: `veydris_session=${token}`,
        },
        body: JSON.stringify({
          ecosystem: "go",
          rawManifestText: goMod,
          projectName: "go-gateway",
        }),
      })
    );
    expect(res.status).toBe(200);
    const data = await res.json();
    expect(data.summary.owaspA06Status).toBe("FAIL");
    expect(data.vulnerabilities.some((v: { cveId: string }) => v.cveId === "CVE-2023-44487")).toBe(true);
    expect(data.cyclonedxSbom.components[0].purl).toMatch(/^pkg:golang\//);
  });

  it("formats native Slack Block Kit, Discord Embed, and Generic JSON webhook payloads", () => {
    const samplePayload: WebhookPayload = {
      event: "vulnerability.critical",
      targetName: "Core API",
      targetUrl: "https://api.example.com",
      totalFindings: 3,
      criticalCount: 1,
      highCount: 2,
      newSecurityScore: 68,
      timestamp: "2026-11-26T18:50:00.000Z",
      findings: [
        {
          title: "SQL Injection in /search",
          severity: "CRITICAL",
          cvssScore: 9.8,
          affectedUrl: "https://api.example.com/search",
          cweId: "CWE-89",
        },
      ],
    };

    const slackBody = buildWebhookRequestBody(
      "https://hooks.slack.com/services/T000/B000/XXXX",
      samplePayload
    ) as { blocks?: unknown[]; text?: string };
    expect(Array.isArray(slackBody.blocks)).toBe(true);
    expect(slackBody.blocks!.length).toBe(3);

    const discordBody = buildWebhookRequestBody(
      "https://discord.com/api/webhooks/12345/abcdef",
      samplePayload
    ) as { embeds?: Array<{ color: number; fields: unknown[] }> };
    expect(Array.isArray(discordBody.embeds)).toBe(true);
    expect(discordBody.embeds![0].color).toBe(0xe11d48);
    expect(discordBody.embeds![0].fields.length).toBe(4);

    const genericBody = buildWebhookRequestBody("https://siem.example.com/hook", samplePayload) as {
      event?: string;
    };
    expect(genericBody.event).toBe("vulnerability.critical");
  });
});
