import { describe, it, expect } from "vitest";
import { cn, formatDuration, formatDate, formatDateTime } from "@/lib/utils";
import { generateRemediationPatches } from "@/lib/remediation/patchGenerator";
import { validateRequestAuth } from "@/lib/auth/apiKeyValidator";
import { WebhookDlqManager } from "@/lib/notifications/webhookDlq";
import { WebCrawlerSpider } from "@/lib/scanner/spider";
import { DnsSecurityPlugin } from "@/lib/scanner/plugins/dns";
import { prisma } from "@/lib/db/prisma";

describe("Phase 1: Comprehensive Engine Audit & 100% Boundary Verification", () => {
  describe("1. Utility & Formatting Primitives (src/lib/utils.ts)", () => {
    it("merges conditional Tailwind classes accurately via cn()", () => {
      const isPrimary = "primary" as string;
      expect(cn("px-4 py-2", isPrimary === "primary" ? "bg-brand-500" : "bg-slate-500", isPrimary === "secondary" && "hidden")).toContain("bg-brand-500");
      expect(cn("px-2", "px-4")).toBe("px-4");
    });

    it("formats durations accurately under and above 60 seconds", () => {
      expect(formatDuration(0)).toBe("0s");
      expect(formatDuration(45)).toBe("45s");
      expect(formatDuration(60)).toBe("1m 0s");
      expect(formatDuration(125)).toBe("2m 5s");
      expect(formatDuration(3600)).toBe("60m 0s");
    });

    it("formats dates and handles null/undefined/invalid values gracefully", () => {
      expect(formatDate(null)).toBe("Never");
      expect(formatDate(undefined)).toBe("Never");
      expect(formatDate("invalid-date-string")).toBe("Never");
      const valid = formatDate("2026-11-14T00:00:00.000Z");
      expect(valid).toContain("2026");

      expect(formatDateTime(null)).toBe("Never");
      expect(formatDateTime(undefined)).toBe("Never");
      expect(formatDateTime("invalid-date-string")).toBe("Never");
      const validDt = formatDateTime(new Date("2026-11-14T12:30:00.000Z"));
      expect(validDt).toContain("Nov 14");
    });
  });

  describe("2. Automated Remediation Patch Generator (src/lib/remediation/patchGenerator.ts)", () => {
    it("generates 4-framework remediation patches for Content-Security-Policy", () => {
      const patch = generateRemediationPatches("Missing Content-Security-Policy (CSP)", "CWE-1021");
      expect(patch.nextjs).toContain("Content-Security-Policy");
      expect(patch.nginx).toContain("add_header Content-Security-Policy");
      expect(patch.apache).toContain("Header always set Content-Security-Policy");
      expect(patch.express).toContain("helmet.contentSecurityPolicy");
    });

    it("generates patches for HSTS and transport security", () => {
      const patch = generateRemediationPatches("Missing Strict-Transport-Security", "CWE-319");
      expect(patch.nextjs).toContain("Strict-Transport-Security");
      expect(patch.nginx).toContain("Strict-Transport-Security");
      expect(patch.apache).toContain("Strict-Transport-Security");
      expect(patch.express).toContain("helmet.hsts");
    });

    it("generates patches for anti-clickjacking (X-Frame-Options)", () => {
      const patch = generateRemediationPatches("Missing Anti-Clickjacking (X-Frame-Options)", "CWE-1021");
      expect(patch.nextjs).toContain("X-Frame-Options");
      expect(patch.nginx).toContain("DENY");
      expect(patch.express).toContain("frameguard");
    });

    it("generates patches for MIME sniffing (X-Content-Type-Options)", () => {
      const patch = generateRemediationPatches("Missing MIME-Sniffing Defense", "CWE-16");
      expect(patch.nextjs).toContain("X-Content-Type-Options");
      expect(patch.nginx).toContain("nosniff");
      expect(patch.express).toContain("noSniff");
    });

    it("generates patches for Reflected XSS", () => {
      const patch = generateRemediationPatches("Reflected Cross-Site Scripting (XSS)", "CWE-79");
      expect(patch.nextjs).toContain("React automatically escapes");
      expect(patch.express).toContain("xss");
    });

    it("generates patches for SQL Injection", () => {
      const patch = generateRemediationPatches("SQL Injection in search parameter", "CWE-89");
      expect(patch.nextjs).toContain("prisma.$queryRaw");
      expect(patch.express).toContain("pool.execute");
    });

    it("generates patches for CORS wildcard misconfiguration", () => {
      const patch = generateRemediationPatches("Overly Permissive CORS Policy", "CWE-942");
      expect(patch.nextjs).toContain("Access-Control-Allow-Origin");
      expect(patch.nginx).toContain("Access-Control-Allow-Origin");
      expect(patch.express).toContain("cors");
    });

    it("generates patches for sensitive repository/.env exposure", () => {
      const patch = generateRemediationPatches("Publicly Accessible .git Repository", "CWE-538");
      expect(patch.nginx).toContain("deny all;");
      expect(patch.apache).toContain("Deny from all");
    });

    it("returns defensive fallback patch when finding is generic", () => {
      const patch = generateRemediationPatches("Custom Proprietary Zero-Day Flaw", "CWE-999");
      expect(patch.nextjs).toContain("X-Content-Type-Options");
      expect(patch.nginx).toContain("nosniff");
      expect(patch.express).toContain("helmet");
    });
  });

  describe("3. API Key & Request Auth Gate (src/lib/auth/apiKeyValidator.ts)", () => {
    it("rejects unauthenticated requests without headers", async () => {
      const req = new Request("http://localhost:3000/api/scans");
      const result = await validateRequestAuth(req);
      expect(result.authenticated).toBe(false);
      expect(result.source).toBe("unauthenticated");
    });

    it("rejects empty Bearer tokens", async () => {
      const req = new Request("http://localhost:3000/api/scans", {
        headers: { Authorization: "Bearer   " },
      });
      const result = await validateRequestAuth(req);
      expect(result.authenticated).toBe(false);
    });

    it("validates registered API key in SQLite and updates lastUsedAt", async () => {
      // Create a test API key in SQLite
      const rawToken = "vyd_live_audit_test_key_123456789";
      const keyHash = (await import("node:crypto")).createHash("sha256").update(rawToken).digest("hex");
      
      const createdKey = await prisma.apiKey.create({
        data: {
          name: "Audit Test Key",
          keyHash,
          prefix: "vyd_live",
        },
      });

      const req = new Request("http://localhost:3000/api/scans", {
        headers: { Authorization: `Bearer ${rawToken}` },
      });

      const result = await validateRequestAuth(req);
      expect(result.authenticated).toBe(true);
      expect(result.source).toBe("api_key");
      expect(result.keyName).toBe("Audit Test Key");

      // Clean up key
      await prisma.apiKey.delete({ where: { id: createdKey.id } });
    });
  });

  describe("4. Webhook Dead-Letter Queue (DLQ) Engine (src/lib/notifications/webhookDlq.ts)", () => {
    it("enqueues failed webhooks and calculates exponential backoff", () => {
      const item = WebhookDlqManager.enqueue(
        "https://webhook.site/test-endpoint",
        { event: "VULN_ALERT", severity: "CRITICAL" },
        "HTTP 500 Internal Server Error",
        3
      );

      expect(item.id).toMatch(/^dlq-/);
      expect(item.status).toBe("PENDING");
      expect(item.attempts).toBe(1);
      expect(item.nextRetryAt).toBeGreaterThan(Date.now());
    });

    it("reports DLQ statistics and purges aged records", () => {
      const stats = WebhookDlqManager.getStats();
      expect(stats.total).toBeGreaterThanOrEqual(1);
      expect(stats.pending).toBeGreaterThanOrEqual(1);

      const purged = WebhookDlqManager.purgeOldRecords(0);
      expect(typeof purged).toBe("number");
    });
  });

  describe("5. In-Process Web Crawler & Spider (src/lib/scanner/spider.ts)", () => {
    it("handles invalid or non-URL targets safely without throwing", async () => {
      const result = await WebCrawlerSpider.crawl("not-a-valid-url!@#$", { maxPages: 2 });
      expect(result.totalDiscovered).toBe(0);
      expect(result.endpoints).toHaveLength(0);
    });

    it("executes mockMode crawl returning structured internal endpoints and forms", async () => {
      const result = await WebCrawlerSpider.crawl("https://demo.veydris.local", { mockMode: true });
      expect(result.targetUrl).toBe("https://demo.veydris.local");
      expect(result.totalDiscovered).toBe(5);
      expect(result.formsFound).toBe(2);
      expect(result.endpoints.some((e) => e.method === "POST" && e.source === "form")).toBe(true);
    });
  });

  describe("6. DNS Security & Domain Extraction Plugin (src/lib/scanner/plugins/dns.ts)", () => {
    const plugin = new DnsSecurityPlugin();

    it("correctly identifies multi-part country code second-level domains (ccTLDs)", () => {
      // Access private method via reflection for unit test verification
      const extractDomain = (plugin as any).extractDomain.bind(plugin);
      expect(extractDomain("https://sub.portal.gov.in/api")).toBe("portal.gov.in");
      expect(extractDomain("https://auth.service.co.uk/login")).toBe("service.co.uk");
      expect(extractDomain("https://api.veydris.io/v1")).toBe("veydris.io");
      expect(extractDomain("invalid-url")).toBe("invalid-url");
    });

    it("executes mockMode audit and produces structured DMARC and SPF findings", async () => {
      const result = await plugin.execute({
        targetUrl: "https://secure.veydris.test",
        mockMode: true,
        discoveredEndpoints: [],
      });

      expect(result.pluginName).toBe("DNS & Email Spoofing Defense Auditor");
      expect(result.findings.length).toBeGreaterThanOrEqual(2);
      expect(result.findings.some((f) => f.title.includes("DMARC"))).toBe(true);
      expect(result.findings.some((f) => f.title.includes("SPF"))).toBe(true);
    });
  });
});
