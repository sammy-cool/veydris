# Search and AI discovery

Veydris serves four public HTML pages: `/`, `/docs`, `/docs/self-hosting`, and `/docs/security-scanning`. They have distinct titles, descriptions, canonical URLs and sitemap entries. The dashboard and authentication routes are not public documentation; their existing access controls and crawler restrictions remain in place. Robots directives are not access controls.

## Deploy and verify

Set `NEXT_PUBLIC_APP_URL` to the public origin (for the hosted product, `https://veydris.onrender.com`) before the production build. If a custom domain is added later, configure it consistently and redirect the old public origin; a custom domain is not required to begin indexing.

Use a disposable local test database for verification. Run `npm test -- src/tests/seo-metadata.test.ts`, `npm audit`, and `npm run verify:all`. Keep the strict release coverage requirement unchanged. A passing development CI job is not evidence of full coverage or a published release.

After deployment, visit all four public routes signed out. Verify HTTP 200, unique title and canonical in rendered HTML, meaningful headings, working internal links, keyboard navigation and mobile reflow. Check `/robots.txt` and `/sitemap.xml`. Inspect the homepage JSON-LD and social image; do not publish fabricated reviews, prices, usage data or test claims.

## Search Console and Bing

1. Add the exact HTTPS URL-prefix property at https://search.google.com/search-console/. For HTML tag verification copy only the `content` value of the issued meta tag into the hosting environment variable `GOOGLE_SITE_VERIFICATION`, redeploy, and verify the property. Do not paste a full HTML tag or API credential. If already verified, keep the existing verification method.
2. Submit `https://veydris.onrender.com/sitemap.xml`. Use URL Inspection to inspect the homepage and three public documentation URLs and request indexing when appropriate. This does not guarantee indexing or ranking.
3. Add or import the site at https://www.bing.com/webmasters/. Submit the same sitemap. If Bing requests its HTML meta tag, configure the `content` value as `BING_SITE_VERIFICATION` and rebuild.
4. Public routes are allowed by the wildcard robots rule. For ChatGPT search, confirm host/CDN access for OAI-SearchBot. Do not expose the dashboard or sensitive API endpoints to improve visibility. No special AI-only content or prompt directives are needed.

## Queries and evidence

| Intent | Destination | Suggested query to measure (not a ranking claim) |
| --- | --- | --- |
| Brand | `/` | Veydris; Veydris security scanner |
| Evaluate | `/docs` | open source AppSec console |
| Install | `/docs/self-hosting` | self hosted application security scanner; Docker DAST SAST scanner |
| Learn/use | `/docs/security-scanning` | DAST SAST SBOM security scanning; open source security scanning workflow |

Collect a baseline from Search Console and Bing before drawing conclusions. Review indexed URLs, impressions, clicks, CTR, average position by query/page, and Core Web Vitals. Track qualified users reaching the repository, documentation and workspace onboarding; do not use fake clicks, backlink schemes or automated reviews. Record AI answer citations for a small fixed set of relevant queries, with date and platform; these are sampled observations, not universal rankings.

Publish further guides only when they add first-hand value: reproducible authorized test fixtures, scan limitations, setup troubleshooting and documented comparisons. Include versions, methodology and actual evidence when publishing benchmarks. Keep the website and README synchronized. Do not publish the same thin article under many keyword variants.

References: [Google AI search guidance](https://developers.google.com/search/docs/fundamentals/ai-optimization-guide), [Google title guidance](https://developers.google.com/search/docs/appearance/title-link), [Google crawling and indexing FAQ](https://developers.google.com/search/help/crawling-index-faq), [Bing sitemaps](https://www2.bing.com/webmasters/help/sitemaps-3b5cf6ed), [OpenAI search eligibility](https://help.openai.com/en/articles/9237897-searching-the-web-with-chatgpt).
