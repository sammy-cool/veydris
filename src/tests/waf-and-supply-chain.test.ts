import { describe, it, expect } from "vitest";
import { createSignedSessionToken } from "@/lib/auth/sessionToken";
import {
  generateWafVirtualPatch,
  generateBatchWafRules,
} from "@/lib/remediation/wafRuleGenerator";
import {
  auditSupplyChain,
  auditWorkspaceDependencies,
  compareSemver,
  extractNpmComponents,
} from "@/lib/scanner/sbomSupplyChainEngine";
import { POST as wafPost } from "@/app/api/remediation/waf/route";
import { GET as supplyChainGet, POST as supplyChainPost } from "@/app/api/supply-chain/route";

describe("Virtual Patching (WAF Rule Export) & SBOM Supply Chain Suite", () => {
  describe("WAF Virtual Patch Generator", () => {
    it("generates ModSecurity, Nginx, and Cloudflare rules for SQLi, XSS, Headers, and Exposure", () => {
      const sqli = generateWafVirtualPatch({
        id: "v-sqli",
        title: "SQL Injection in /api/users",
        cweId: "CWE-89",
        severity: "CRITICAL",
        affectedUrl: "https://api.example.com/api/users?id=1",
      });
      expect(sqli.ruleId).toBeGreaterThanOrEqual(950000);
      expect(sqli.modsecurity).toContain("SecRule");
      expect(sqli.modsecurity).toContain("CWE-89");
      expect(sqli.nginx).toContain("location ^~ /api/users");
      expect(sqli.nginx).toContain("return 403;");
      expect(sqli.cloudflare).toContain("union select");

      const headers = generateWafVirtualPatch({
        title: "Missing Content-Security-Policy Header",
        cweId: "CWE-693",
        affectedUrl: "/dashboard",
      });
      expect(headers.nginx).toContain("Content-Security-Policy");
      expect(headers.nginx).toContain("X-Frame-Options");

      const batch = generateBatchWafRules([sqli, headers].map((b) => ({ title: b.vulnerabilityTitle })), "nginx");
      expect(batch).toContain("Veydris Autonomous Virtual Patching Ruleset (NGINX)");
    });

    it("enforces Zero-Trust RBAC on POST /api/remediation/waf and supports attachment download", async () => {
      const unauthReq = new Request("http://localhost/api/remediation/waf", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ vulnerability: { title: "XSS in search" } }),
      });
      const unauthRes = await wafPost(unauthReq);
      expect(unauthRes.status).toBe(401);

      const token = await createSignedSessionToken({ email: "sec@veydris.test", role: "OPERATOR" });
      const authReq = new Request("http://localhost/api/remediation/waf", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: `veydris_session=${token}`,
        },
        body: JSON.stringify({
          format: "modsecurity",
          download: true,
          vulnerability: {
            title: "Reflected XSS in /search",
            cweId: "CWE-79",
            severity: "HIGH",
            affectedUrl: "https://app.example.com/search?q=1",
          },
        }),
      });
      const authRes = await wafPost(authReq);
      expect(authRes.status).toBe(200);
      expect(authRes.headers.get("Content-Disposition")).toContain("veydris-modsecurity-rules.conf");
      const text = await authRes.text();
      expect(text).toContain("SecRule");
    });
  });

  describe("SBOM & Supply Chain Engine (OWASP A06)", () => {
    it("parses semver tuples, extracts lockfile components, and detects known CVEs in CycloneDX v1.5", async () => {
      expect(compareSemver("4.17.19", "4.17.21")).toBe(-1);
      expect(compareSemver("4.17.21", "4.17.21")).toBe(0);
      expect(compareSemver("15.5.28", "15.2.3")).toBe(1);

      const comps = extractNpmComponents(
        { name: "demo", dependencies: { lodash: "^4.17.19" } },
        {
          lockfileVersion: 3,
          packages: {
            "": { name: "demo", version: "1.0.0" },
            "node_modules/lodash": { version: "4.17.19", license: "MIT" },
            "node_modules/minimist": { version: "1.2.5", license: "MIT" },
          },
        }
      );
      expect(comps.length).toBe(2);
      expect(comps[0].purl).toContain("pkg:npm/");

      const audit = await auditSupplyChain({
        projectName: "demo-service",
        manifestJson: {
          name: "demo-service",
          version: "2.0.0",
          dependencies: { lodash: "4.17.19", minimist: "1.2.5" },
        },
      });
      expect(audit.summary.owaspA06Status).toBe("FAIL");
      expect(audit.summary.criticalCount).toBeGreaterThanOrEqual(1);
      expect(audit.cyclonedxSbom.bomFormat).toBe("CycloneDX");
      expect(audit.cyclonedxSbom.specVersion).toBe("1.5");
      expect(audit.cyclonedxSbom.vulnerabilities.length).toBeGreaterThanOrEqual(2);
    });

    it("audits current workspace dependencies and enforces RBAC on /api/supply-chain", async () => {
      const workspaceAudit = await auditWorkspaceDependencies(process.cwd(), false);
      expect(workspaceAudit.summary.totalComponents).toBeGreaterThan(10);
      expect(workspaceAudit.cyclonedxSbom.specVersion).toBe("1.5");

      const unauthGet = await supplyChainGet(new Request("http://localhost/api/supply-chain"));
      expect(unauthGet.status).toBe(401);

      const auditorToken = await createSignedSessionToken({ email: "auditor@veydris.test", role: "AUDITOR" });
      const authGet = await supplyChainGet(
        new Request("http://localhost/api/supply-chain?format=cyclonedx", {
          headers: { Cookie: `veydris_session=${auditorToken}` },
        })
      );
      expect(authGet.status).toBe(200);
      expect(authGet.headers.get("Content-Type")).toContain("application/vnd.cyclonedx+json");

      const auditorPost = await supplyChainPost(
        new Request("http://localhost/api/supply-chain", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Cookie: `veydris_session=${auditorToken}`,
          },
          body: JSON.stringify({ manifestJson: { name: "x", dependencies: {} } }),
        })
      );
      expect(auditorPost.status).toBe(403);
    });
  });
});
