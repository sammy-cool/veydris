import { describe, it, expect } from "vitest";
import robots from "@/app/robots";
import sitemap from "@/app/sitemap";

describe("Robots & Sitemap Metadata Generation", () => {
  it("generates robots.txt rules protecting sensitive routes", () => {
    const config = robots();
    expect(config.rules).toBeDefined();
    expect(config.sitemap).toContain("sitemap.xml");

    const rules = Array.isArray(config.rules) ? config.rules[0] : config.rules;
    expect(rules.disallow).toContain("/api/");
  });

  it("generates sitemap entries with priority and changeFrequency", () => {
    const entries = sitemap();
    expect(Array.isArray(entries)).toBe(true);
    expect(entries.length).toBeGreaterThan(0);
    expect(entries[0].priority).toBe(1.0);
    expect(entries.some((e) => e.url.includes("/login"))).toBe(true);
  });
});
