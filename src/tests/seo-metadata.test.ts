import { describe, it, expect } from "vitest";
import robots from "@/app/robots";
import sitemap from "@/app/sitemap";
import { GET as getSecurityTxt } from "@/app/.well-known/security.txt/route";
import { HEAD as headHealth, GET as getHealth } from "@/app/api/health/route";
import OpenGraphImage, { size as ogSize } from "@/app/opengraph-image";
import TwitterImage, { size as twitterSize } from "@/app/twitter-image";
import * as systemRepository from "@/lib/repositories/systemRepository";
import { BRAND } from "@/config/brand";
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
    expect(entries[0].priority).toBe(1.0);
    expect(entries[0].lastModified).toBeUndefined();
    // Login & register emit noindex meta in their layouts, so they must not be submitted in sitemap.xml
    expect(entries.some((e) => e.url.includes("/login"))).toBe(false);
    expect(entries.some((e) => e.url.includes("/register"))).toBe(false);
    expect(entries.some((e) => e.url.includes("/dashboard"))).toBe(false);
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

  it("supports zero-overhead HEAD liveness probe on /api/health", async () => {
    const headRes = await headHealth();
    expect(headRes.status).toBe(200);

    const getRes = await getHealth(new Request("http://localhost:3000/api/health"));
    expect(getRes.status).toBe(200);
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
    } finally {
      spy.mockRestore();
    }
  });
});
