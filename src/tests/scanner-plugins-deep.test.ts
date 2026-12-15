/* eslint-disable sonarjs/no-clear-text-protocols */
import { describe, it, expect, vi, afterEach } from "vitest";
import { SecurityHeadersPlugin } from "@/lib/scanner/plugins/headers";
import { DnsSecurityPlugin } from "@/lib/scanner/plugins/dns";
import { OwaspTop10Plugin } from "@/lib/scanner/plugins/owasp";
import { WebCrawlerSpider } from "@/lib/scanner/spider";
import { LoadGenerator } from "@/lib/stress/loadGenerator";

// Exercise the real SSRF validator before each mocked scanner HTTP request.
vi.mock("node:dns/promises", async (importOriginal) => ({
  ...await importOriginal<typeof import("node:dns/promises")>(),
  lookup: vi.fn(async (hostname: string) => {
    if (["insecure.example.test", "secure.example.test", "unreachable.test", "vulnerable.example.test", "app.test"].includes(hostname)) {
      return [{ address: "93.184.216.34", family: 4 }];
    }
    throw new Error(`No DNS fixture for ${hostname}`);
  }),
}));

describe("SecurityHeadersPlugin Deep Coverage Suite", () => {
  const originalFetch = global.fetch;

  afterEach(() => {
    global.fetch = originalFetch;
    vi.restoreAllMocks();
  });

  it("executes mockMode and returns deterministic findings", async () => {
    const plugin = new SecurityHeadersPlugin();
    const result = await plugin.execute({
      targetUrl: "https://example.com",
      mockMode: true,
    });

    expect(result.pluginName).toBe(plugin.name);
    expect(result.findings.length).toBe(2);
    expect(result.findings.some((f) => f.title.includes("Content-Security-Policy"))).toBe(true);
    expect(result.findings.some((f) => f.title.includes("Strict-Transport-Security"))).toBe(true);
  });

  it("detects insecure plaintext HTTP and all missing security headers", async () => {
    const plugin = new SecurityHeadersPlugin();
    global.fetch = vi.fn().mockImplementation(() => {
      return Promise.resolve(
        new Response("OK", {
          status: 200,
          headers: new Headers({
            "content-type": "text/html",
          }),
        })
      );
    });

    const result = await plugin.execute({
      targetUrl: "http://insecure.example.test",
      mockMode: false,
    });

    expect(result.findings.some((f) => f.title.includes("Plaintext HTTP"))).toBe(true);
    expect(result.findings.some((f) => f.title.includes("Content-Security-Policy"))).toBe(true);
    expect(result.findings.some((f) => f.title.includes("X-Frame-Options"))).toBe(true);
    expect(result.findings.some((f) => f.title.includes("X-Content-Type-Options"))).toBe(true);
  });

  it("detects X-Powered-By and Insecure CORS Wildcard with Credentials", async () => {
    const plugin = new SecurityHeadersPlugin();
    global.fetch = vi.fn().mockResolvedValue(
      new Response("OK", {
        status: 200,
        headers: new Headers({
          "content-security-policy": "default-src 'self'",
          "strict-transport-security": "max-age=31536000",
          "x-frame-options": "DENY",
          "x-content-type-options": "nosniff",
          "x-powered-by": "Express 4.19.2",
          "access-control-allow-origin": "*",
          "access-control-allow-credentials": "true",
        }),
      })
    );

    const result = await plugin.execute({
      targetUrl: "https://secure.example.test",
      mockMode: false,
    });

    expect(result.findings.some((f) => f.title.includes("Framework Technology Disclosure"))).toBe(true);
    expect(result.findings.some((f) => f.title.includes("Insecure CORS Wildcard with Credentials"))).toBe(true);
  });

  it("handles unreachable targets without fabricating false-positive findings when HEAD and GET fetch reject", async () => {
    const plugin = new SecurityHeadersPlugin();
    global.fetch = vi.fn().mockRejectedValue(new Error("Connection refused ECONNREFUSED"));

    const result = await plugin.execute({
      targetUrl: "https://unreachable.test",
      mockMode: false,
    });

    expect(result.findings.length).toBe(0);
    expect(result.logs.some((l) => l.includes("Target unreachable during header audit"))).toBe(true);
  });
});

describe("DnsSecurityPlugin Deep Coverage Suite", () => {
  it("executes mockMode and returns SPF and DMARC findings", async () => {
    const plugin = new DnsSecurityPlugin();
    const result = await plugin.execute({
      targetUrl: "https://domain-test.com",
      mockMode: true,
    });

    expect(result.findings.length).toBe(2);
    expect(result.findings.some((f) => f.title.includes("DMARC"))).toBe(true);
    expect(result.findings.some((f) => f.title.includes("SPF"))).toBe(true);
  });

  it("skips internal IPs, localhost, and .local / .internal domains", async () => {
    const plugin = new DnsSecurityPlugin();

    const localhostRes = await plugin.execute({
      targetUrl: "http://localhost:3000",
      mockMode: false,
    });
    expect(localhostRes.findings.length).toBe(0);
    expect(localhostRes.logs.some((l) => l.includes("is an IP/internal host"))).toBe(true);

    const ipRes = await plugin.execute({
      targetUrl: "http://192.168.1.10",
      mockMode: false,
    });
    expect(ipRes.findings.length).toBe(0);

    const internalRes = await plugin.execute({
      targetUrl: "https://k8s.cluster.internal",
      mockMode: false,
    });
    expect(internalRes.findings.length).toBe(0);
  });

  it("resolves apex domain correctly for ccTLDs and standard domains", () => {
    const plugin = new DnsSecurityPlugin();
    const extract = (plugin as any).extractDomain.bind(plugin);

    expect(extract("https://api.portal.gov.in")).toBe("portal.gov.in");
    expect(extract("https://auth.sub.example.co.uk")).toBe("example.co.uk");
    expect(extract("https://app.veydris.io")).toBe("veydris.io");
    expect(extract("http://127.0.0.1:8080")).toBe("127.0.0.1");
    expect(extract("http://:80")).toBe("veydris.local");
  });
});

describe("OwaspTop10Plugin Deep Coverage Suite", () => {
  const originalFetch = global.fetch;

  afterEach(() => {
    global.fetch = originalFetch;
    vi.restoreAllMocks();
  });

  it("executes mockMode returning standard OWASP findings", async () => {
    const plugin = new OwaspTop10Plugin();
    const result = await plugin.execute({
      targetUrl: "https://test.veydris.io",
      mockMode: true,
    });

    expect(result.findings.length).toBe(3);
    expect(result.findings.some((f) => f.title.includes("SQL Injection"))).toBe(true);
    expect(result.findings.some((f) => f.title.includes("Reflected Cross-Site Scripting"))).toBe(true);
    expect(result.findings.some((f) => f.title.includes("Rate Limiting"))).toBe(true);
  });

  it("detects live reflected XSS canary and SQL syntax disclosure", async () => {
    const plugin = new OwaspTop10Plugin();

    global.fetch = vi.fn().mockImplementation(async (urlStr: string, init?: RequestInit) => {
      const decodedUrl = decodeURIComponent(String(urlStr));

      if (init?.method === "OPTIONS") {
        return new Response(null, {
          status: 200,
          headers: new Headers({
            allow: "GET, POST, OPTIONS, TRACE",
            server: "Apache/2.4.52 (Ubuntu)",
          }),
        });
      }

      const parsed = new URL(String(urlStr));

      if (decodedUrl.includes("<veydris-xss-")) {
        const q = parsed.searchParams.get("query") || parsed.searchParams.get("q") || "";
        return new Response(`<html><body>Search results for ${q}</body></html>`, { status: 200 });
      }

      const qVal = parsed.searchParams.get("query") || parsed.searchParams.get("q") || "";
      if (qVal.includes("' OR '1'='1")) {
        return new Response("Warning: mysqli_fetch_array() expects parameter 1 to be valid PostgreSQL result", {
          status: 500,
        });
      }

      return new Response("OK", { status: 200 });
    });

    const result = await plugin.execute({
      targetUrl: "https://vulnerable.example.test",
      mockMode: false,
      discoveredEndpoints: [
        {
          url: "https://vulnerable.example.test/search",
          method: "GET",
          source: "form",
          parameterNames: ["query"],
        },
      ],
    });

    expect(result.findings.some((f) => f.title.includes("Reflected Cross-Site Scripting"))).toBe(true);
    expect(result.findings.some((f) => f.title.includes("SQL Database Error Signature Disclosure"))).toBe(true);
    expect(result.findings.some((f) => f.title.includes("Insecure HTTP TRACE Method Enabled"))).toBe(true);
    expect(result.findings.some((f) => f.title.includes("Verbose Web Server Banner Disclosure"))).toBe(true);
  });
});

describe("WebCrawlerSpider In-Process Parsing Suite", () => {
  const originalFetch = global.fetch;

  afterEach(() => {
    global.fetch = originalFetch;
    vi.restoreAllMocks();
  });

  it("handles invalid target URLs gracefully", async () => {
    const result = await WebCrawlerSpider.crawl("not-a-valid-url-at-all", { mockMode: false });
    expect(result.totalDiscovered).toBe(0);
    expect(result.endpoints).toEqual([]);
  });

  it("crawls HTML body, extracts forms, inputs, scripts, and anchor links", async () => {
    const mockHtml = `
      <!DOCTYPE html>
      <html>
        <head>
          <script src="/static/bundle.js"></script>
        </head>
        <body>
          <a href="/about">About Us</a>
          <a href="/contact">Contact</a>
          <a href="mailto:support@app.test">Email Us</a>
          <a href="javascript:void(0)">Do Nothing</a>
          <form action="/login" method="POST">
            <input type="text" name="email" />
            <input type="password" name="password" />
            <button type="submit">Sign In</button>
          </form>
        </body>
      </html>
    `;

    global.fetch = vi.fn().mockImplementation(async (urlStr: string) => {
      const url = String(urlStr);
      if (url.includes("/static/bundle.js")) {
        return new Response("console.log('loaded');", {
          headers: new Headers({ "content-type": "application/javascript" }),
        });
      }
      return new Response(mockHtml, {
        headers: new Headers({ "content-type": "text/html" }),
      });
    });

    const result = await WebCrawlerSpider.crawl("https://app.test", {
      mockMode: false,
      maxPages: 3,
    });

    expect(result.totalDiscovered).toBeGreaterThan(0);
    expect(result.formsFound).toBeGreaterThanOrEqual(1);
    expect(result.endpoints.some((e) => e.source === "form" && e.method === "POST")).toBe(true);
    expect(result.endpoints.some((e) => e.source === "script")).toBe(true);
  });
});

describe("Stress Engine & WAF Evasion Probing Suite", () => {
  it("executes calibrated simulation with WAF evasion enabled", async () => {
    const generator = new LoadGenerator();
    const result = await generator.execute({
      targetUrl: "https://api.veydris.test/v1/data",
      concurrency: 10,
      durationSec: 2,
      mockMode: true,
      wafEvasion: true,
    });

    expect(result.wafEvasionProbes).toBeDefined();
    expect(result.wafEvasionProbes?.length).toBe(5);
    expect(typeof result.wafResilienceScore).toBe("number");
    expect(result.wafResilienceScore).toBeGreaterThan(0);
  });
});
