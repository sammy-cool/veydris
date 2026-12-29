# Public product and discovery

The public homepage describes the current self-hosted source, dependency, finding and performance review workflows. Live network scanning remains paused, and simulations are not measured security evidence. The availability selector does not show fabricated posture scores, mitigation percentages or compliance verdicts. Historical screenshots in the README are explicitly labelled as such.

`src/config/public-capabilities.ts` supplies the shared public positioning and selectable capability descriptions. `src/config/discovery.ts` defines the public page titles, descriptions and canonical URLs and supplies the sitemap. The homepage server component owns its metadata and JSON-LD; the root layout provides the shared base URL and optional webmaster verification. Authentication and console layouts retain noindex. Robots exclusions and metadata do not enforce authorization; middleware and route authorization do that. The application retains the existing configured public origin; set `NEXT_PUBLIC_APP_URL` to your actual public HTTPS origin before building. No fake ratings, fabricated reviews or search-rank claims are added.

## Public guide

`/docs/performance-evidence` explains demand assumptions, recorded k6 and Prometheus evidence, regression review, and scope-bound engineering decisions. It does not imply active execution, authenticated measurements or release approval. Linked from the homepage and public documentation navigation, it is included automatically in the sitemap.

## Acceptance after deployment

1. Run `npm run verify:release` using the repository's required Node and npm versions. The native configuration tests do not replace integration tests, production builds or browser tests.
2. Inspect rendered titles, descriptions, canonical URLs, robots tags, JSON-LD, sitemap and social images. Verify that all five sitemap URLs return public content and that private routes remain excluded. Verify keyboard navigation, small screens, and social-card rendering.
3. Submit the sitemap through the verified site account in Search Console; inspect individual public URLs and monitor crawl/index status and real impressions. A sitemap is a discovery hint, not an indexing guarantee. Use real field performance measurements rather than claiming a Lighthouse or Core Web Vitals score that has not been measured.
4. Recheck capability descriptions against the current release. Search visibility, rich results, and citation by answer engines are not guaranteed by metadata.

References: [Google structured data guidelines](https://developers.google.com/search/docs/appearance/structured-data/sd-policies), [Next.js metadata](https://nextjs.org/docs/app/api-reference/functions/generate-metadata), [k6 thresholds](https://grafana.com/docs/k6/latest/using-k6/thresholds/), [k6 checks](https://grafana.com/docs/k6/latest/using-k6/checks/).
