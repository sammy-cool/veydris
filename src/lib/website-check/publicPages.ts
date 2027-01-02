import { BUILD_REVISION_HEADER, normalizeBuildRevision } from "@/config/build-revision.mjs";
import { BRAND } from "@/config/brand";
import { PUBLIC_PAGES } from "@/config/discovery";
import { SITE_CHECK_OPT_IN, SITE_CHECK_PAGE_LIMIT } from "@/config/site-check.mjs";
import { readBoundedTextWithCompletion } from "@/lib/scanner/responseLimits";
import type { DefaultTreeAdapterTypes } from "parse5";

const pagePaths = Object.values(PUBLIC_PAGES).map(page => page.path);
const allowedPaths = new Set<string>(pagePaths);
// The sitemap XML namespace is an identifier, not a network destination.
// eslint-disable-next-line sonarjs/no-clear-text-protocols
const sitemapNamespace = "http://www.sitemaps.org/schemas/sitemap/0.9";
const requestTimeoutMs = 5000;
const htmlEvidenceBytes = 64 * 1024;
const reservedSegment = /^(?:admin|api|auth|cart|checkout|dashboard|login|logout|register|reset-password|settings|sign-in|signout)$/i;

type TitleEvidence = "present" | "missing" | "unknown";
type IndexDirective = "noindex" | "none";
type HtmlEvidence = {
  title: TitleEvidence;
  indexDirective?: IndexDirective;
  canonicalMismatch?: string;
  canonicalMatchesSitemap?: true;
  completeHtml?: true;
  missingLanguage?: true;
};
type PageCheck = { path: string; observation: string } & (
  ({ passed: true; throttled?: never } & Partial<HtmlEvidence>) |
  { passed: false; nextStep: string; throttled?: boolean }
);
type DiscoveredPage = PageCheck & { source: "sitemap" | "homepage" };
type PublicFix = { path: string; observation: string; nextStep: string; canonicalTarget?: string };

export function firstPublicFix(report: WebsiteCheck): PublicFix | null {
  const failed = report.pages.find(page => page.path === PUBLIC_PAGES.home.path && !page.passed)
    ?? report.pages.find(page => !page.passed);
  if (failed && !failed.passed) return failed;
  const excluded = report.pages.find(page => page.source === "sitemap" && page.passed && page.indexDirective);
  if (excluded?.passed) return {
    path: excluded.path,
    observation: `The sitemap lists this page, but its robots meta tag says ${excluded.indexDirective}.`,
    nextStep: "If this page should appear in search, remove the directive and recheck. If the exclusion is intentional, remove the URL from the sitemap.",
  };
  const differentCanonical = report.pages.find(page => page.passed && page.canonicalMismatch);
  if (differentCanonical?.passed) return {
    path: differentCanonical.path,
    observation: "The HTML canonical points to a different URL than the sitemap.",
    canonicalTarget: differentCanonical.canonicalMismatch,
    nextStep: "Choose the URL you want in search and use it in both the sitemap and the canonical link. Then check again.",
  };
  const untitled = report.pages.find(page => page.passed && page.title === "missing");
  if (untitled) return {
    path: untitled.path,
    observation: "The HTML head has no page title.",
    nextStep: "Add a descriptive title in the page’s HTML head, then check again.",
  };
  const linked = report.pages.find(page => page.source === "homepage" && page.passed && !page.indexDirective);
  const excludedPaths = new Set(report.pages.filter(page => page.passed && page.indexDirective).map(page => page.path));
  const path = linked?.path ?? report.omitted.find(path => !excludedPaths.has(path));
  if (!path) return null;
  const nextStep = linked
    ? "Add this page to the sitemap if it should be indexed, then check again."
    : "Verify that this page is public and intended for search before adding it to the sitemap.";
  return { path, observation: "Missing from the sitemap.", nextStep };
}

type ObservedBuild = { state: "matched"; revision: string } | { state: "unknown" | "partial" | "mixed" };
export type WebsiteCheck = {
  checkedAt: string;
  pages: DiscoveredPage[];
  omitted: string[];
  stopped: boolean;
  build: ObservedBuild;
  unchecked?: number;
};

function observedBuild(revisions: Array<string | null>): ObservedBuild {
  const known = new Set(revisions.filter(revision => revision !== null));
  if (known.size > 1) return { state: "mixed" };
  if (!known.size) return { state: "unknown" };
  if (revisions.length < 2 || revisions.includes(null)) return { state: "partial" };
  return { state: "matched", revision: [...known][0] };
}

function parseUrl(value: string, base?: string) {
  try {
    return new URL(value, base);
  } catch {
    return null;
  }
}

export function deployedSiteOrigin(value: string) {
  const address = value.trim();
  if (address.length > 254 + 9 || !/^https:\/\/[a-z0-9.-]+\/?$/i.test(address)) return null;
  const url = parseUrl(address);
  if (!url || url.protocol !== "https:" || url.href !== url.origin + "/") return null;
  const domain = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]$/i;
  if (!domain.test(url.hostname) || /\.(?:local|localhost|internal|localdomain|lan|home\.arpa)$/i.test(url.hostname) || url.port) return null;
  return url.origin;
}

function isPublicSitemapPath(path: string) {
  return path.length <= 129 && /^\/(?:[a-z0-9_-]+\/)*[a-z0-9_-]*$/i.test(path)
    && !path.split("/").some(segment => reservedSegment.test(segment));
}

function sitemapPaths(xml: string, origin: string, external: boolean) {
  const document = new DOMParser().parseFromString(xml, "application/xml");
  const root = document.documentElement;
  if (document.doctype || document.querySelector("parsererror") || root.localName !== "urlset" || root.namespaceURI !== sitemapNamespace) {
    throw new Error("The sitemap is not a valid URL list. Check /sitemap.xml and try again.");
  }

  // Canonical production entries also describe the local build. Fetch only
  // known public paths on the current browser origin, never the sitemap URLs.
  const origins = new Set(external ? [origin] : [origin, new URL(BRAND.productionUrl).origin]);
  const paths = new Map<string, Set<string>>();
  const permitsPath = external ? isPublicSitemapPath : (path: string) => allowedPaths.has(path);
  for (const entry of root.getElementsByTagNameNS(sitemapNamespace, "loc")) {
    const url = parseUrl(entry.textContent?.trim() ?? "");
    if (url && origins.has(url.origin) && permitsPath(url.pathname) && url.href === url.origin + url.pathname) {
      const entries = paths.get(url.pathname) ?? new Set<string>();
      entries.add(url.href);
      paths.set(url.pathname, entries);
    }
  }
  return paths;
}

function requestOptions(signal: AbortSignal, external = false): RequestInit {
  return {
    cache: "no-store",
    credentials: "omit",
    mode: external ? "cors" : "same-origin",
    referrerPolicy: "no-referrer",
    redirect: "manual",
    signal: AbortSignal.any([signal, AbortSignal.timeout(requestTimeoutMs)]),
  };
}

function observePage(path: string, response: Response, reference: string): PageCheck {
  if (response.type === "opaqueredirect" || (response.status >= 300 && response.status < 400)) {
    return { path, passed: false, observation: "Redirected.", nextStep: `Open the page to find its final URL. Update the ${reference}, then check again.` };
  }
  if (response.status === 429) {
    return { path, passed: false, throttled: true, observation: "HTTP 429. Rate limited.",
      nextStep: "Wait before checking again. If ordinary visits keep getting blocked, review the rate limit for this route." };
  }
  if (response.status !== 200) {
    return { path, passed: false, observation: `HTTP ${response.status}.`, nextStep: response.status >= 500
      ? "Check the server logs for this route, then recheck after the error is fixed."
      : `Open the route in a signed-out browser. Restore public access or remove the ${reference} if the page should be private.` };
  }
  if (response.headers.get("content-type")?.split(";")[0].trim().toLowerCase() !== "text/html") {
    return { path, passed: false, observation: "HTTP 200 with a non-HTML content type.",
      nextStep: `Check the response content type. Restore the HTML page or remove the ${reference} if the URL is for data.` };
  }
  return { path, passed: true, observation: "HTTP 200 · HTML" };
}

function elementChild(parent: DefaultTreeAdapterTypes.ParentNode | undefined, name: string) {
  return parent?.childNodes.find((node): node is DefaultTreeAdapterTypes.Element =>
    "tagName" in node && node.tagName === name);
}

function attributeOf(node: DefaultTreeAdapterTypes.Element, name: string) {
  return node.attrs.find(attribute => attribute.name === name)?.value;
}

function indexExclusion(head: DefaultTreeAdapterTypes.Element | undefined) {
  for (const node of head?.childNodes ?? []) {
    if (!("tagName" in node) || node.tagName !== "meta") continue;
    const name = attributeOf(node, "name");
    if (name?.trim().toLowerCase() !== "robots") continue;
    const content = attributeOf(node, "content");
    const directive = content?.toLowerCase().split(",").map(rule => rule.trim())
      .find((rule): rule is IndexDirective => rule === "noindex" || rule === "none");
    if (directive) return directive;
  }
}

function observeCanonical(head: DefaultTreeAdapterTypes.Element | undefined, sitemapUrls: ReadonlySet<string>) {
  let matched = false;
  for (const node of head?.childNodes ?? []) {
    if (!("tagName" in node) || node.tagName !== "link") continue;
    const rel = attributeOf(node, "rel")?.toLowerCase().split(/\s+/);
    if (!rel?.includes("canonical") || node.attrs.some(({ name }) => ["hreflang", "lang", "media", "type"].includes(name))) continue;
    const url = parseUrl(attributeOf(node, "href") ?? "");
    if (!url || !["https:", "http:"].includes(url.protocol) || url.username || url.password) continue;
    if (sitemapUrls.has(url.href)) {
      matched = true;
      continue;
    }
    const target = url.origin + url.pathname;
    const shortened = target.length > 160 ? target.slice(0, 160) + "…" : target;
    return { canonicalMismatch: url.search || url.hash ? shortened + " (query or fragment omitted)" : shortened };
  }
  return matched ? { canonicalMatchesSitemap: true as const } : {};
}

function homepageAnchor(node: DefaultTreeAdapterTypes.Element, origin: string, base: string) {
  if (attributeOf(node, "download") !== undefined) return;
  const target = parseUrl(attributeOf(node, "href") ?? "#", base);
  if (target?.origin === origin && allowedPaths.has(target.pathname) && target.href === origin + target.pathname) return target.pathname;
}

function homepageLinks(root: DefaultTreeAdapterTypes.Element | undefined, origin: string): string[] {
  const pending = [...(root?.childNodes ?? [])].reverse();
  const anchors: DefaultTreeAdapterTypes.Element[] = [];
  let href: string | undefined;
  while (pending.length) {
    const node = pending.pop()!;
    if (!("tagName" in node)) continue;
    for (let index = node.childNodes.length - 1; index >= 0; index--) pending.push(node.childNodes[index]);
    if (node.tagName === "base" && node.namespaceURI === root?.namespaceURI) href ??= attributeOf(node, "href");
    if (node.tagName === "a") anchors.push(node);
  }
  const base = parseUrl(href ?? "/", origin)?.href ?? origin;
  const paths = anchors.map(anchor => homepageAnchor(anchor, origin, base)).filter(path => path !== undefined);
  return [...new Set(paths)];
}

async function observeHtml(
  response: Response, signal: AbortSignal, sitemapUrls: ReadonlySet<string> | null, linkOrigin?: string,
): Promise<{ evidence: HtmlEvidence; links?: string[] }> {
  try {
    const [{ text, complete }, { parse }] = await Promise.all([
      readBoundedTextWithCompletion(response, htmlEvidenceBytes, requestTimeoutMs),
      import("parse5"),
    ]);
    signal.throwIfAborted();
    const root = elementChild(parse(text), "html");
    const head = elementChild(root, "head");
    const title = elementChild(head, "title");
    const hasTitle = title?.childNodes.some(node => "value" in node && node.value.trim());
    const titleAbsence = complete ? "missing" : "unknown";
    const canonical = sitemapUrls ? observeCanonical(head, sitemapUrls) : {};
    const evidence = {
      title: hasTitle ? "present" : titleAbsence,
      indexDirective: indexExclusion(head),
      canonicalMismatch: canonical.canonicalMismatch,
      ...(canonical.canonicalMatchesSitemap && { canonicalMatchesSitemap: true }),
      ...(complete && { completeHtml: true }),
      ...(complete && root && !attributeOf(root, "lang")?.trim() && { missingLanguage: true }),
    } satisfies HtmlEvidence;
    return { evidence, links: linkOrigin ? homepageLinks(root, linkOrigin) : undefined };
  } catch {
    signal.throwIfAborted();
    return { evidence: { title: "unknown" } };
  }
}

async function checkPage(
  path: string, sitemapUrls: ReadonlySet<string> | null, signal: AbortSignal, request: typeof fetch, origin: string,
  external: boolean,
): Promise<{ page: PageCheck; revision: string | null; links?: string[] }> {
  try {
    const response = await request(external ? origin + path : path, requestOptions(signal, external));
    const page = observePage(path, response, sitemapUrls ? "sitemap entry" : "homepage link");
    const revision = normalizeBuildRevision(response.headers.get(BUILD_REVISION_HEADER));
    if (page.passed) {
      const linkOrigin = !external && path === PUBLIC_PAGES.home.path ? origin : undefined;
      const { evidence, links } = await observeHtml(response, signal, sitemapUrls, linkOrigin);
      return { page: { ...page, ...evidence }, revision, links };
    }
    void response.body?.cancel().catch(() => {});
    return { page, revision };
  } catch {
    signal.throwIfAborted();
    return { page: { path, passed: false, observation: "No response within the check.",
      nextStep: external ? "Open the route directly and confirm that its public response permits this browser check."
        : "Open the route directly. If it also fails there, check the hosting logs and retry when the site responds." }, revision: null };
  }
}

async function readSitemap(origin: string, signal: AbortSignal, request: typeof fetch, external: boolean) {
  if (external && deployedSiteOrigin(origin) !== origin) throw new Error("Enter the root HTTPS address of your public site.");
  const sitemapUrl = external ? origin + "/sitemap.xml" : "/sitemap.xml";
  const response = await request(sitemapUrl, requestOptions(signal, external));
  if (!response.ok) {
    void response.body?.cancel().catch(() => {});
    throw new Error("The sitemap could not be opened. Check /sitemap.xml and try again.");
  }
  if (external && response.headers.get(SITE_CHECK_OPT_IN) !== "1") {
    void response.body?.cancel().catch(() => {});
    throw new Error(`The browser reached your sitemap, but it could not read the required ${SITE_CHECK_OPT_IN}: 1 response header.`);
  }
  const sitemap = await readBoundedTextWithCompletion(response, 32_768, requestTimeoutMs);
  if (!sitemap.complete) throw new Error("The sitemap exceeds the browser check’s 32 KiB limit.");
  signal.throwIfAborted();
  return { paths: sitemapPaths(sitemap.text, origin, external), revision: normalizeBuildRevision(response.headers.get(BUILD_REVISION_HEADER)) };
}

export async function checkPublicWebsite(
  origin: string,
  signal: AbortSignal,
  request = fetch,
  onDiscovery?: (count: number) => void,
  external = false,
  onPageChecked?: (completed: number) => void,
): Promise<WebsiteCheck> {
  const { paths, revision: sitemapRevision } = await readSitemap(origin, signal, request, external);
  const selected = external ? [...paths].slice(0, SITE_CHECK_PAGE_LIMIT) : paths;
  const pending = new Map<string, ReadonlySet<string> | null>(selected);
  onDiscovery?.(pending.size);
  const revisions = [sitemapRevision];
  const pages: DiscoveredPage[] = [];
  for (const [path, sitemapUrls] of pending) {
    signal.throwIfAborted();
    const { page, revision, links } = await checkPage(path, sitemapUrls, signal, request, origin, external);
    revisions.push(revision);
    pages.push({ ...page, source: sitemapUrls ? "sitemap" : "homepage" });
    onPageChecked?.(pages.length);
    if (page.throttled) break;
    const previousSize = pending.size;
    for (const link of links ?? []) {
      if (!pending.has(link)) pending.set(link, null);
    }
    if (pending.size > previousSize) onDiscovery?.(pending.size);
  }
  return {
    checkedAt: new Date().toISOString(),
    pages,
    omitted: external ? [] : pagePaths.filter(path => !paths.has(path)),
    stopped: pages.length < pending.size,
    build: observedBuild(revisions),
    ...(external ? { unchecked: paths.size - pending.size } : {}),
  };
}
