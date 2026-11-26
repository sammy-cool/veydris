import { describe, it, expect, afterEach } from "vitest";
import { randomUUID } from "node:crypto";
import { prisma } from "@/lib/db/prisma";
import { createSignedSessionToken } from "@/lib/auth/sessionToken";
import { extractDomain, enumerateSubdomains } from "@/lib/scanner/subdomainEnumerator";
import { GitHubPrBot } from "@/lib/remediation/githubPrBot";
import { POST as supplyChainPost } from "@/app/api/supply-chain/route";
import { POST as wafPost } from "@/app/api/remediation/waf/route";

describe("Coverage Expansion: Subdomain Enumerator, GitHub PR Bot & Target Integrations", () => {
  const createdTargetIds: string[] = [];

  afterEach(async () => {
    for (const targetId of createdTargetIds.splice(0)) {
      await prisma.vulnerability.deleteMany({ where: { targetId } });
      await prisma.scanJob.deleteMany({ where: { targetId } });
      await prisma.target.delete({ where: { id: targetId } }).catch(() => {});
    }
  });

  it("extracts apex domains and preserves IPv4/IPv6 literals safely", () => {
    expect(extractDomain("https://api.staging.veydris.io/v1/health")).toBe("veydris.io");
    expect(extractDomain("127.0.0.1:8080")).toBe("127.0.0.1");
    expect(extractDomain("http://[::1]:3000/login")).toBe("::1");
    expect(extractDomain("sub.example.com")).toBe("example.com");
  });

  it("safely handles enumerateSubdomains on IP literals without throwing", async () => {
    const ipResult = await enumerateSubdomains("http://127.0.0.1:3000", ["api", "admin"]);
    expect(Array.isArray(ipResult)).toBe(true);
    expect(ipResult.length).toBe(0);
  });

  it("runs GitHubPrBot in DRY_RUN mode and produces git remediation instructions", async () => {
    const res = await GitHubPrBot.createSecurityPr({
      repo: "sammy-cool/veydris",
      filePath: "src/app/api/test.ts",
      remediatedContent: "// fixed",
      prTitle: "[Security] Fix CWE-89",
      prBody: "Automated fix",
      dryRun: true,
    });

    expect(res.success).toBe(true);
    expect(res.mode).toBe("DRY_RUN");
    expect(res.branchName).toContain("veydris/security-fix-");
    expect(res.instructions).toContain("git checkout -b");
  });

  it("promotes OWASP A06 Supply Chain CVEs to target backlog and exports target-wide WAF bundle", async () => {
    const target = await prisma.target.create({
      data: {
        name: `Supply Chain Target ${Date.now()}`,
        url: `https://sc-${randomUUID()}.example.com`,
        environment: "production",
        securityScore: 100,
        sslStatus: "VALID",
      },
    });
    createdTargetIds.push(target.id);

    const adminToken = await createSignedSessionToken({ email: "admin@veydris.test", role: "ADMIN" });

    const promoteReq = new Request("http://localhost/api/supply-chain", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: `veydris_session=${adminToken}`,
      },
      body: JSON.stringify({
        targetId: target.id,
        promoteToBacklog: true,
        manifestJson: {
          name: "svc-a06",
          version: "1.0.0",
          dependencies: { lodash: "4.17.19", minimist: "1.2.5" },
        },
      }),
    });
    const promoteRes = await supplyChainPost(promoteReq);
    const promoteText = await promoteRes.text();
    expect(promoteRes.status, promoteText).toBe(200);
    const promoteData = JSON.parse(promoteText);
    expect(promoteData.promotion.promotedCount).toBe(2);
    expect(promoteData.promotion.skippedCount).toBe(0);

    // Second promotion should deduplicate
    const promoteAgainReq = new Request("http://localhost/api/supply-chain", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: `veydris_session=${adminToken}`,
      },
      body: JSON.stringify({
        targetId: target.id,
        promoteToBacklog: true,
        manifestJson: {
          name: "svc-a06",
          version: "1.0.0",
          dependencies: { lodash: "4.17.19", minimist: "1.2.5" },
        },
      }),
    });
    const promoteAgainRes = await supplyChainPost(promoteAgainReq);
    const promoteAgainData = await promoteAgainRes.json();
    expect(promoteAgainData.promotion.promotedCount).toBe(0);
    expect(promoteAgainData.promotion.skippedCount).toBe(2);

    // Target-wide WAF bundle export should include promoted vulnerabilities
    const wafReq = new Request("http://localhost/api/remediation/waf", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: `veydris_session=${adminToken}`,
      },
      body: JSON.stringify({
        targetId: target.id,
        format: "nginx",
        download: true,
      }),
    });
    const wafRes = await wafPost(wafReq);
    expect(wafRes.status).toBe(200);
    const wafText = await wafRes.text();
    expect(wafText).toContain("Findings Covered: 2");
  });
});
