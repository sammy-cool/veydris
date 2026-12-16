import { safeScannerFetch, readBoundedText } from "@/lib/scanner/safeFetch";

/**
 * Autonomous In-Process Web Crawler & Endpoint Spider
 * Discovers internal hyperlinks, form action handlers, and API endpoints
 * without requiring heavyweight external browser binaries.
 */

export interface DiscoveredEndpoint {
  url: string;
  method: "GET" | "POST" | "PUT" | "DELETE" | "HEAD";
  source: "anchor" | "form" | "script" | "meta";
  statusCode?: number;
  contentType?: string;
  parameterNames: string[];
}

export interface CrawlResult {
  targetUrl: string;
  baseOrigin: string;
  durationMs: number;
  totalDiscovered: number;
  endpoints: DiscoveredEndpoint[];
  formsFound: number;
}

function extractFormInputs(formBody: string): string[] {
  const paramNames: string[] = [];
  const inputRegex = /<input\b[^>]*name=["']([^"']+)["'][^>]*>/gi;
  let inputMatch: RegExpExecArray | null;
  while ((inputMatch = inputRegex.exec(formBody)) !== null) {
    paramNames.push(inputMatch[1]);
  }
  return paramNames;
}

function extractForms(html: string, currentUrl: string, baseOrigin: string, discovered: Map<string, DiscoveredEndpoint>): number {
  let count = 0;
  const formRegex = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
  let formMatch: RegExpExecArray | null;

  while ((formMatch = formRegex.exec(html)) !== null) {
    count++;
    const formAttributes = formMatch[1] || "";
    const formBody = formMatch[2] || "";

    const actionMatch = formAttributes.match(/action=["']([^"']*)["']/i);
    const methodMatch = formAttributes.match(/method=["']([^"']*)["']/i);

    const rawAction = actionMatch ? actionMatch[1] : currentUrl;
    const method = (methodMatch ? methodMatch[1].toUpperCase() : "GET") as "GET" | "POST";
    const paramNames = extractFormInputs(formBody);

    try {
      const resolvedUrl = new URL(rawAction, currentUrl);
      const resolvedAction = resolvedUrl.toString();
      if ((resolvedUrl.protocol === "http:" || resolvedUrl.protocol === "https:") && resolvedUrl.origin === baseOrigin) {
        discovered.set(`${method}:${resolvedAction}`, {
          url: resolvedAction,
          method,
          source: "form",
          parameterNames: paramNames,
        });
      }
    } catch {
      // Skip malformed form action URLs discovered during HTML crawling
    }
  }
  return count;
}

function extractAnchors(
  html: string,
  currentUrl: string,
  baseOrigin: string,
  visited: Set<string>,
  queue: string[],
  maxPages: number
): void {
  const anchorRegex = /<a\b[^>]*href=["']([^"'#\s]+)["'][^>]*>/gi;
  let anchorMatch: RegExpExecArray | null;

  while ((anchorMatch = anchorRegex.exec(html)) !== null) {
    const rawHref = anchorMatch[1];
    if (rawHref.startsWith("mailto:") || rawHref.startsWith("tel:") || rawHref.startsWith("javascript:")) {
      continue;
    }
    try {
      const resolved = new URL(rawHref, currentUrl);
      resolved.hash = ""; // Strip URL fragments
      const cleanUrl = resolved.toString();

      if ((resolved.protocol === "http:" || resolved.protocol === "https:") && resolved.origin === baseOrigin && !visited.has(cleanUrl) && queue.length < maxPages * 2) {
        queue.push(cleanUrl);
      }
    } catch {
      // Skip unparseable href values discovered during HTML crawling
    }
  }
}

function extractScripts(html: string, currentUrl: string, baseOrigin: string, discovered: Map<string, DiscoveredEndpoint>): void {
  const scriptRegex = /<script\b[^>]*src=["']([^"']+)["'][^>]*>/gi;
  let scriptMatch: RegExpExecArray | null;

  while ((scriptMatch = scriptRegex.exec(html)) !== null) {
    try {
      const resolvedUrl = new URL(scriptMatch[1], currentUrl);
      const resolved = resolvedUrl.toString();
      if ((resolvedUrl.protocol === "http:" || resolvedUrl.protocol === "https:") && resolvedUrl.origin === baseOrigin && !discovered.has(resolved)) {
        discovered.set(resolved, {
          url: resolved,
          method: "GET",
          source: "script",
          parameterNames: [],
        });
      }
    } catch {
      // Skip unparseable script src attributes discovered during HTML crawling
    }
  }
}

function getMockCrawlResult(targetUrl: string, baseOrigin: string): CrawlResult {
  const mockEndpoints: DiscoveredEndpoint[] = [
    { url: `${baseOrigin}/`, method: "GET", source: "anchor", statusCode: 200, parameterNames: [] },
    { url: `${baseOrigin}/api/v1/search`, method: "GET", source: "form", statusCode: 200, parameterNames: ["q", "page"] },
    { url: `${baseOrigin}/auth/login`, method: "POST", source: "form", statusCode: 200, parameterNames: ["username", "password"] },
    { url: `${baseOrigin}/dashboard`, method: "GET", source: "anchor", statusCode: 200, parameterNames: [] },
    { url: `${baseOrigin}/api/health`, method: "GET", source: "script", statusCode: 200, parameterNames: [] },
  ];
  return {
    targetUrl,
    baseOrigin,
    durationMs: 45,
    totalDiscovered: mockEndpoints.length,
    endpoints: mockEndpoints,
    formsFound: 2,
  };
}

export class WebCrawlerSpider {
  /**
   * Crawls target web application up to maxPages and depth.
   */
  public static async crawl(
    targetUrl: string,
    options: {
      maxPages?: number;
      timeoutMs?: number;
      mockMode?: boolean;
      signal?: AbortSignal;
    } = {}
  ): Promise<CrawlResult> {
    options.signal?.throwIfAborted();
    const start = Date.now();
    const maxPages = options.maxPages || 15;
    const timeoutMs = options.timeoutMs || 3500;

    let parsedBase: URL;
    try {
      parsedBase = new URL(/^https?:\/\//i.test(targetUrl) ? targetUrl : `https://${targetUrl}`);
    } catch {
      return {
        targetUrl,
        baseOrigin: targetUrl,
        durationMs: 0,
        totalDiscovered: 0,
        endpoints: [],
        formsFound: 0,
      };
    }

    const baseOrigin = parsedBase.origin;

    if (options.mockMode) {
      return getMockCrawlResult(targetUrl, baseOrigin);
    }

    const visited = new Set<string>();
    const queue: string[] = [parsedBase.toString()];
    const discovered: Map<string, DiscoveredEndpoint> = new Map();
    let formsCount = 0;

    while (queue.length > 0 && visited.size < maxPages) {
      options.signal?.throwIfAborted();
      const currentUrl = queue.shift()!;
      if (visited.has(currentUrl)) continue;
      visited.add(currentUrl);

      try {
        const res = await safeScannerFetch(
          currentUrl,
          {
            method: "GET",
            signal: options.signal,
            headers: {
              "User-Agent": "Veydris-Security-Spider/1.0",
              Accept: "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
            },
          },
          timeoutMs
        );

        const contentType = res.headers.get("content-type") || "";
        discovered.set(currentUrl, {
          url: currentUrl,
          method: "GET",
          source: "anchor",
          statusCode: res.status,
          contentType,
          parameterNames: Array.from(new URL(currentUrl).searchParams.keys()),
        });

        // Only parse HTML responses for links and forms
        if (contentType.includes("text/html") || contentType.includes("application/xhtml")) {
          const html = await readBoundedText(res, 1_000_000);
          formsCount += extractForms(html, currentUrl, baseOrigin, discovered);
          extractAnchors(html, currentUrl, baseOrigin, visited, queue, maxPages);
          extractScripts(html, currentUrl, baseOrigin, discovered);
        } else {
          await res.body?.cancel().catch(() => {});
        }
      } catch {
        options.signal?.throwIfAborted();
        // Individual link fetch failure does not halt crawl loop
      }
    }

    const endpoints = Array.from(discovered.values());

    return {
      targetUrl,
      baseOrigin,
      durationMs: Date.now() - start,
      totalDiscovered: endpoints.length,
      endpoints,
      formsFound: formsCount,
    };
  }
}
