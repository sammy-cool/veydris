import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync } from 'node:fs';
import { registerHooks } from 'node:module';
import { CAPABILITY_IDS, CAPABILITY_VIEWS, PUBLIC_POSITIONING, nextCapability } from '../src/config/public-capabilities.ts';
const hooks = registerHooks({ resolve(specifier, context, nextResolve) {
  if (specifier === '@/config/discovery') return nextResolve(new URL('../src/config/discovery.ts', import.meta.url).href, context);
  const names = ['./brand', './public-capabilities'];
  if (names.includes(specifier)) return nextResolve(new URL(`../src/config/${specifier.slice(2)}.ts`, import.meta.url).href, context);
  return nextResolve(specifier, context);
} });
const { PUBLIC_PAGES, publicMetadata, publicUrl, homepageStructuredData } = await import('../src/config/discovery.ts');
const { default: sitemap } = await import('../src/app/sitemap.ts');
hooks.deregister();
const source = path => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');

test('public metadata and structured data share truthful positioning', () => {
  const meta = publicMetadata(PUBLIC_PAGES.home);
  const software = homepageStructuredData('1.0.0')['@graph'][1];
  assert.equal(meta.title, "Veydris | Open-source Website Release Checks");
  assert.equal(meta.description, PUBLIC_POSITIONING.description);
  assert.equal(software.description, meta.description);
  assert.match(PUBLIC_POSITIONING.availability, /Hosted scanning and traffic tests are paused/);
  assert.equal(software.applicationCategory, "DeveloperApplication");
  assert.equal(software.offers.price, 0);
  assert.equal(software.aggregateRating, undefined);
});
test('public guides have distinct canonicals, metadata and source routes', () => {
  const pages = Object.values(PUBLIC_PAGES);
  assert.deepEqual(sitemap().map(entry => entry.url), pages.map(page => publicUrl(page.path)));
  assert.equal(new Set(pages.map(page => publicUrl(page.path))).size, pages.length);
  assert.equal(new Set(pages.map(page => page.title)).size, pages.length);
  for (const page of pages) {
    const url = new URL(publicUrl(page.path));
    assert.equal(url.pathname, page.path);
    assert.equal(publicMetadata(page).openGraph.url, url.href);
    assert.ok(existsSync(new URL(`../src/app${page.path === '/' ? '' : page.path}/page.tsx`, import.meta.url)));
    assert.ok(!/^\/(api|dashboard|login|register|reset-password)(\/|$)/.test(page.path));
  }
});
test('search and social previews identify sample DAST and reviewer-supplied evidence', () => {
  const scanning = publicMetadata(PUBLIC_PAGES.scanning);
  for (const preview of [scanning, scanning.openGraph, scanning.twitter]) {
    assert.match(preview.title, /sample DAST/i);
    assert.match(preview.description, /live network scanning is paused/i);
  }
  const review = publicMetadata(PUBLIC_PAGES.review);
  for (const preview of [review, review.openGraph, review.twitter]) {
    assert.match(preview.description, /imported local HTTP timings/i);
    assert.match(preview.description, /record your browser observations/i);
    assert.match(preview.description, /copy a Markdown summary/i);
  }
});
test('homepage metadata is not inherited from the shared root layout', () => {
  assert.doesNotMatch(source('src/app/layout.tsx'), /PUBLIC_PAGES\.home|canonical:/);
  assert.match(source('src/app/page.tsx'), /metadata = publicMetadata\(PUBLIC_PAGES.home\)/);
  assert.match(source('src/app/page.tsx'), /homepageStructuredData/);
  for (const route of ['dashboard','login','register','reset-password']) {
    assert.match(source(`src/app/${route}/layout.tsx`), /index: false, follow: false/);
  }
});
test('capability view lists actual available modes instead of invented KPIs', () => {
  assert.deepEqual(CAPABILITY_IDS, ['dast','sast','sbom']);
  const views = JSON.stringify(CAPABILITY_VIEWS);
  assert.match(views, /Sample only/);
  assert.match(views, /Paused/);
  assert.match(views, /Not verified/);
  assert.match(views, /Explicit opt-in/);
  assert.doesNotMatch(views, /DEFCON|Deflected|Grade A|0 Blockers|Active KEVs/);
});
test('keyboard capability navigation wraps and handles Home and End', () => {
  assert.equal(nextCapability('dast', 'ArrowLeft'), 'sbom');
  assert.equal(nextCapability('sbom', 'ArrowRight'), 'dast');
  assert.equal(nextCapability('sast', 'ArrowRight'), 'sbom');
  assert.equal(nextCapability('sast', 'ArrowLeft'), 'dast');
  assert.equal(nextCapability('sbom', 'Home'), 'dast');
  assert.equal(nextCapability('dast', 'End'), 'sbom');
  assert.equal(nextCapability('dast', 'Tab'), null);
});
test('landing and social card consume the shared positioning and performance guide', () => {
  const landing = source('src/components/landing/LandingPage.tsx');
  const social = source('src/app/opengraph-image.tsx');
  for (const value of [landing, social]) assert.match(value, /BRAND.motto/);
  assert.match(landing, /PUBLIC_POSITIONING.description/);
  assert.match(social, /BRAND.descriptor/);
  assert.match(landing, /PUBLIC_PAGES.performance.path/);
  assert.match(source('src/app/docs/layout.tsx'), /PUBLIC_PAGES.performance.path/);
  assert.match(source('src/app/docs/performance-evidence/page.tsx'), /does not run active load tests/);
  assert.doesNotMatch(landing, /98% Deflected|Proactively detects exposed|Secure Your Web Attack Surface Today/);
});
