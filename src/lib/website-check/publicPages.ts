import { BUILD_REVISION_HEADER, normalizeBuildRevision } from "@/config/build-revision.mjs";
import { BRAND } from "@/config/brand";
import { PUBLIC_PAGES } from "@/config/discovery";
import { readBoundedText } from "@/lib/scanner/responseLimits";

const pagePaths = Object.values(PUBLIC_PAGES).map(page => page.path);
const allowedPaths = new Set<string>(pagePaths);
// The sitemap XML namespace is an identifier, not a network destination.
// eslint-disable-next-line sonarjs/no-clear-text-protocols
const sitemapNamespace = "http://www.sitemaps.org/schemas/sitemap/0.9";
const requestTimeoutMs = 5000;

export type PageCheck = { path: string; passed: boolean; observation: string; throttled?: boolean };
type ObservedBuild = { state: "matched"; revision: string } | { state: "unknown" | "partial" | "mixed" };
export type WebsiteCheck = { pages: PageCheck[]; omitted: string[]; stopped: boolean; build: ObservedBuild };

function observedBuild(revisions: Array<string | null>): ObservedBuild {
  const known = new Set(revisions.filter(revision => revision !== null));
  if (known.size > 1) return { state: "mixed" };
  if (!known.size) return { state: "unknown" };
  if (revisions.length < 2 || revisions.includes(null)) return { state: "partial" };
  return { state: "matched", revision: [...known][0] };
}

function parseUrl(value: string) {
  try {
    return new URL(value);
  } catch {
    return null;
  }
}

export function matchesWebsite(value: string, origin: string): boolean {
  const url = parseUrl(value.trim());
  return Boolean(url && url.href === origin + "/");
}

function sitemapPaths(xml: string, origin: string) {
  const document = new DOMParser().parseFromString(xml, "application/xml");
  const root = document.documentElement;
  if (document.doctype || document.querySelector("parsererror") || root.localName !== "urlset" || root.namespaceURI !== sitemapNamespace) {
    throw new Error("The sitemap is not a valid URL list. Check /sitemap.xml and try again.");
  }

  // Canonical production entries also describe the local build. Fetch only
  // known public paths on the current browser origin, never the sitemap URLs.
  const origins = new Set([origin, new URL(BRAND.productionUrl).origin]);
  const paths = new Set<string>();
  for (const entry of root.getElementsByTagNameNS(sitemapNamespace, "loc")) {
    const url = parseUrl(entry.textContent?.trim() ?? "");
    if (url && origins.has(url.origin) && allowedPaths.has(url.pathname) && url.href === url.origin + url.pathname) {
      paths.add(url.pathname);
    }
  }
  return paths;
}

function requestOptions(signal: AbortSignal): RequestInit {
  return {
    cache: "no-store",
    credentials: "omit",
    mode: "same-origin",
    redirect: "manual",
    signal: AbortSignal.any([signal, AbortSignal.timeout(requestTimeoutMs)]),
  };
}

function observePage(path: string, response: Response): PageCheck {
  if (response.type === "opaqueredirect" || (response.status >= 300 && response.status < 400)) {
    return { path, passed: false, observation: "Redirected. Publish the final public URL in the sitemap." };
  }
  if (response.status === 429) {
    return { path, passed: false, throttled: true, observation: "Rate limited. Wait before rechecking." };
  }
  if (response.status !== 200) {
    return { path, passed: false, observation: `HTTP ${response.status}. Open the route and check why it is unavailable.` };
  }
  if (response.headers.get("content-type")?.split(";")[0].trim().toLowerCase() !== "text/html") {
    return { path, passed: false, observation: "Expected an HTML page. Check the content type returned by this route." };
  }
  return { path, passed: true, observation: "HTTP 200 · HTML" };
}

async function checkPage(path: string, signal: AbortSignal, request: typeof fetch): Promise<{ page: PageCheck; revision: string | null }> {
  try {
    const response = await request(path, requestOptions(signal));
    void response.body?.cancel().catch(() => {});
    return { page: observePage(path, response), revision: normalizeBuildRevision(response.headers.get(BUILD_REVISION_HEADER)) };
  } catch {
    signal.throwIfAborted();
    return { page: { path, passed: false, observation: "No response within the check. Open the route and check the connection." }, revision: null };
  }
}

export async function checkPublicWebsite(origin: string, signal: AbortSignal, request = fetch): Promise<WebsiteCheck> {
  const response = await request("/sitemap.xml", requestOptions(signal));
  if (!response.ok) {
    void response.body?.cancel().catch(() => {});
    throw new Error("The sitemap could not be opened. Check /sitemap.xml and try again.");
  }
  const paths = sitemapPaths(await readBoundedText(response, 32_768, requestTimeoutMs), origin);
  const revisions = [normalizeBuildRevision(response.headers.get(BUILD_REVISION_HEADER))];
  const pages: PageCheck[] = [];
  for (const path of paths) {
    signal.throwIfAborted();
    const { page, revision } = await checkPage(path, signal, request);
    revisions.push(revision);
    pages.push(page);
    if (page.throttled) break;
  }
  return {
    pages,
    omitted: pagePaths.filter(path => !paths.has(path)),
    stopped: pages.length < paths.size,
    build: observedBuild(revisions),
  };
}
