import { describe, it, expect } from "vitest";
import robots from "@/app/robots";
import sitemap from "@/app/sitemap";
import { GET as getSecurityTxt } from "@/app/.well-known/security.txt/route";
import { HEAD as headHealth, GET as getHealth } from "@/app/api/health/route";
import OpenGraphImage, { size as ogSize } from "@/app/opengraph-image";
import TwitterImage, { size as twitterSize } from "@/app/twitter-image";
import * as systemRepository from "@/lib/repositories/systemRepository";
import { BRAND } from "@/config/brand";
import { PUBLIC_PAGES, publicMetadata, publicUrl, homepageStructuredData, siteVerification } from "@/config/discovery";
import { renderToStaticMarkup } from "react-dom/server";
import { createElement } from "react";
import DocsPage, { metadata as docsMetadata } from "@/app/docs/page";
import SelfHostingPage, { metadata as hostingMetadata } from "@/app/docs/self-hosting/page";
import SecurityScanningPage, { metadata as scanningMetadata } from "@/app/docs/security-scanning/page";
import PerformanceEvidencePage, { metadata as performanceMetadata } from "@/app/docs/performance-evidence/page";
import { metadata as rootMetadata } from "@/app/layout";
import { metadata as homeMetadata } from "@/app/page";
import { metadata as reviewMetadata } from "@/app/review/page";
import DocsLayout from "@/app/docs/layout";
import { vi } from "vitest";

describe("Robots & Sitemap Metadata Generation", () => {
  it("generates robots.txt rules protecting sensitive routes", () => {
    const config = robots();
    expect(config.rules).toBeDefined();
    expect(config.sitemap).toContain("sitemap.xml");

    const rules = Array.isArray(config.rules) ? config.rules[0] : config.rules;
    expect(rules.disallow).toContain("/api/");
    expect(rules.disallow).toContain("/dashboard/api-docs");
    expect(rules.disallow).toContain("/dashboard");
    expect(rules.allow).toContain("/.well-known/security.txt");
    expect(rules.allow).not.toContain("/dashboard/api-docs");
  });

  it("generates sitemap entries without noindex auth or dashboard routes", () => {
    const entries = sitemap();
    expect(Array.isArray(entries)).toBe(true);
    expect(entries.length).toBeGreaterThan(0);
    expect(entries.map((entry) => entry.url)).toEqual(Object.values(PUBLIC_PAGES).map((page) => publicUrl(page.path)));
    expect(entries[0].lastModified).toBeUndefined();
    // Login & register emit noindex meta in their layouts, so they must not be submitted in sitemap.xml
    expect(entries.some((e) => e.url.includes("/login"))).toBe(false);
    expect(entries.some((e) => e.url.includes("/register"))).toBe(false);
    expect(entries.some((e) => e.url.includes("/dashboard"))).toBe(false);
  });

  it("uses unique public canonicals, titles and source-backed structured data", () => {
    const metadata = [homeMetadata, docsMetadata, hostingMetadata, performanceMetadata, scanningMetadata, reviewMetadata];
    expect(rootMetadata.alternates?.canonical).toBeUndefined();
    expect(homeMetadata).toEqual(publicMetadata(PUBLIC_PAGES.home));
    expect(new Set(metadata.map((entry) => entry.title)).size).toBe(metadata.length);
    expect(metadata.map((entry) => entry.alternates?.canonical)).toEqual(sitemap().map((entry) => entry.url));
    const graph = homepageStructuredData("1.0.0")["@graph"];
    expect(graph.map((entry) => entry["@type"])).toEqual(["WebSite", "SoftwareApplication"]);
    expect(graph[1]).toMatchObject({ sameAs: BRAND.githubRepoUrl, license: "https://opensource.org/license/mit" });
    expect(graph[1]).not.toHaveProperty("aggregateRating");
  });

  it("only emits configured webmaster verification values", () => {
    expect(siteVerification()).toEqual({ google: undefined, other: undefined });
    expect(siteVerification(" google-token ", " bing-token ")).toEqual({ google: "google-token", other: { "msvalidate.01": "bing-token" } });
    expect(siteVerification(" ", " ")).toEqual({ google: undefined, other: undefined });
  });

  it("renders all public guides with meaningful content and navigation without an account", () => {
    const pages = [DocsPage, SelfHostingPage, PerformanceEvidencePage, SecurityScanningPage];
    const headings = ["Veydris documentation", "Self-host Veydris", "Launch readiness and performance evidence", "Security scanning with Veydris"];
    pages.forEach((Page, index) => {
      const html = renderToStaticMarkup(createElement(DocsLayout, null, createElement(Page)));
      expect(html).toContain(`<h1>${headings[index]}</h1>`);
      expect(html).toContain('href="/docs/self-hosting"');
      expect(html).toContain('href="/docs/security-scanning"');
      expect(html).toContain('href="/docs/performance-evidence"');
      expect(html).toContain('id="main-content"');
      expect(html).not.toContain('name="password"');
    });
  });

  it("serves standard RFC 9116 security.txt vulnerability disclosure policy", async () => {
    const res = await getSecurityTxt();
    expect(res.status).toBe(200);
    expect(res.headers.get("Content-Type")).toContain("text/plain");

    const text = await res.text();
    expect(text).toContain("RFC 9116");
    expect(text).toContain(`Contact: mailto:${BRAND.securityEmail}`);
    expect(text).toContain("priyanshu.alt191@gmail.com");
    expect(text).toContain(`Policy: ${BRAND.githubRepoUrl}/blob/main/SECURITY.md`);
    expect(text).toContain("Expires:");
    expect(text).toContain("Canonical:");
  });

  it("renders dynamic 1200x630 OpenGraph and Twitter social share cards", () => {
    expect(ogSize).toEqual({ width: 1200, height: 630 });
    expect(twitterSize).toEqual({ width: 1200, height: 630 });

    const ogResp = OpenGraphImage();
    const twResp = TwitterImage();
    expect(ogResp).toBeInstanceOf(Response);
    expect(twResp).toBeInstanceOf(Response);
  });

  it("supports HEAD liveness probe on /api/health", async () => {
    const headRes = await headHealth();
    expect(headRes.status).toBe(200);
    expect(headRes.headers.get("Cache-Control")).toContain("no-store");

    const getRes = await getHealth(new Request("http://localhost:3000/api/health"));
    expect(getRes.status).toBe(200);
    expect(getRes.headers.get("Cache-Control")).toContain("no-store");
    const health = await getRes.json();
    expect(health.engineStatusBasis).toBe("configuration_not_probe");
    expect(health.engines.dastScanner).toBe("paused");
    expect(health.engines.stressWorkerPool).toBe("model_only");
    expect(health.engines.astSastAnalyzer).toBe("not_probed");
  });

  it("keeps liveness /api/health returning 200 degraded during transient remote DB timeout while strict=true returns 503", async () => {
    const spy = vi
      .spyOn(systemRepository, "probeDatabaseLatencyMs")
      .mockRejectedValueOnce(new Error("Database probe timed out after 2500ms"))
      .mockRejectedValueOnce(new Error("Database probe timed out after 2500ms"));

    try {
      const degradedRes = await getHealth(new Request("http://localhost:3000/api/health"));
      expect(degradedRes.status).toBe(200);
      const degradedBody = await degradedRes.json();
      expect(degradedBody.status).toBe("degraded");
      expect(degradedBody.database.status).toBe("reconnecting");

      const strictRes = await getHealth(new Request("http://localhost:3000/api/health?strict=true"));
      expect(strictRes.status).toBe(503);
      expect(strictRes.headers.get("Cache-Control")).toContain("no-store");
    } finally {
      spy.mockRestore();
    }
  });
});
