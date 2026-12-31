import type { Metadata } from "next";
import { BRAND } from "./brand";
import { PUBLIC_POSITIONING } from "./public-capabilities";

export const PUBLIC_SOCIAL_CARD = {
  alt: `${BRAND.name} — ${BRAND.tagline}`,
  width: 1200,
  height: 630,
} as const;

/** Public, indexable content only. Authentication and console routes are excluded. */
export const PUBLIC_PAGES = {
  home: {
    path: "/",
    title: `${BRAND.name} | ${PUBLIC_POSITIONING.title}`,
    description: PUBLIC_POSITIONING.description,
  },
  docs: {
    path: "/docs",
    title: `${BRAND.name} Documentation | Open-source AppSec`,
    description: "Understand Veydris, choose a security assessment workflow, and find self-hosting, scanning, API and source-code resources without creating an account.",
  },
  hosting: {
    path: "/docs/self-hosting",
    title: `Self-host ${BRAND.name} | Docker, SQLite & libSQL`,
    description: "Set up Veydris from source or Docker, choose persistent SQLite or remote libSQL, configure secrets and registration, and verify your deployment.",
  },
  performance: {
    path: "/docs/performance-evidence",
    title: `Launch readiness & performance evidence | ${BRAND.name}`,
    description: "Plan expected demand, review supplied k6 and Prometheus evidence, compare revisions and document release criteria without generating active traffic.",
  },
  scanning: {
    path: "/docs/security-scanning",
    title: `DAST, SAST & SBOM scanning guide | ${BRAND.name}`,
    description: "Review supplied source, dependency manifests and recorded findings. Explore sample DAST workflows; live network scanning is paused.",
  },
  review: {
    path: "/review",
    title: "Free Release Review | Veydris",
    description: "Compare local HTTP response times, verify a user journey in your browser and share a release summary in a pull request. No account required.",
  },
} as const;

type PublicPage = (typeof PUBLIC_PAGES)[keyof typeof PUBLIC_PAGES];

export function publicUrl(path: PublicPage["path"] | "/sitemap.xml" | "/icon.svg"): string {
  return new URL(path, BRAND.productionUrl).href;
}

export function publicMetadata(page: PublicPage): Metadata {
  return {
    title: page.title,
    description: page.description,
    alternates: { canonical: publicUrl(page.path) },
    openGraph: {
      title: page.title,
      description: page.description,
      url: publicUrl(page.path),
      siteName: BRAND.name,
      type: "website",
      locale: "en_US",
      images: [{ url: "/opengraph-image", ...PUBLIC_SOCIAL_CARD }],
    },
    twitter: {
      card: "summary_large_image",
      title: page.title,
      description: page.description,
      images: [{ url: "/twitter-image", ...PUBLIC_SOCIAL_CARD }],
    },
  };
}

export function siteVerification(google?: string, bing?: string): Metadata["verification"] {
  return {
    google: google?.trim() || undefined,
    other: bing?.trim() ? { "msvalidate.01": bing.trim() } : undefined,
  };
}

export function homepageStructuredData(version: string) {
  const url = publicUrl("/");
  return {
    "@context": "https://schema.org",
    "@graph": [
      { "@type": "WebSite", "@id": `${url}#website`, name: BRAND.name, url },
      {
        "@type": "SoftwareApplication",
        "@id": `${url}#software`,
        name: BRAND.name,
        url,
        sameAs: BRAND.githubRepoUrl,
        softwareVersion: version,
        applicationCategory: "SecurityApplication",
        operatingSystem: "Cross-platform",
        description: PUBLIC_PAGES.home.description,
        license: "https://opensource.org/license/mit",
      },
    ],
  };
}
