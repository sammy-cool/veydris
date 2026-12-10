import type { Metadata, Viewport } from "next";
import Script from "next/script";
import { getTelemetryConfig } from "@/config/telemetry";
import { BRAND } from "@/config/brand";
import { APP_META } from "@/constants";
import "./globals.css";

export const viewport: Viewport = {
  themeColor: "#0b0f19",
  width: "device-width",
  initialScale: 1,
  maximumScale: 5,
};

function resolveMetadataBase(): URL | undefined {
  try {
    return new URL(BRAND.productionUrl);
  } catch {
    return undefined;
  }
}

export const metadata: Metadata = {
  metadataBase: resolveMetadataBase(),
  alternates: { canonical: "/" },
  title: `${BRAND.name} | ${BRAND.tagline}`,
  description:
    "Open-source continuous dynamic security scanning (DAST), AST-based SAST, FIRST CVSS v3.1 scoring, and real-time threat intelligence with zero external cost.",
  keywords: [
    "security scanner",
    "DAST",
    "SAST",
    "attack surface management",
    "CVSS calculator",
    "DevSecOps",
    "vulnerability management",
    "AST code analyzer",
  ],
  authors: [{ name: `${BRAND.name} Security Team` }],
  openGraph: {
    title: `${BRAND.name} — ${BRAND.tagline}`,
    description:
      "Enterprise vulnerability triage, AST-based SAST analysis, automated crawler spidering, and FIRST CVSS v3.1 risk computation.",
    url: BRAND.productionUrl,
    type: "website",
    locale: "en_US",
    siteName: `${BRAND.name} Security`,
  },
  twitter: {
    card: "summary_large_image",
    title: `${BRAND.name} | DevSecOps & Attack Surface Intelligence`,
    description:
      "Zero-cost continuous DAST scanning, AST SAST analysis, and CVSS v3.1 risk computation.",
  },
};

const jsonLd = {
  "@context": "https://schema.org",
  "@type": "SoftwareApplication",
  name: BRAND.name,
  url: BRAND.productionUrl,
  softwareVersion: APP_META.version,
  applicationCategory: "SecurityApplication",
  operatingSystem: "All",
  offers: {
    "@type": "Offer",
    price: "0",
    priceCurrency: "USD",
  },
  description:
    "Autonomous DevSecOps & Attack Surface Management with AST-based SAST, DAST spidering, and FIRST CVSS v3.1 calculation.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  const telemetry = getTelemetryConfig();

  return (
    <html lang="en" className="dark">
      <head>
        <script
          type="application/ld+json"
          dangerouslySetInnerHTML={{ __html: JSON.stringify(jsonLd) }}
        />
      </head>
      <body className="min-h-screen bg-navy-950 text-slate-100 antialiased selection:bg-brand-500 selection:text-white">
        {children}
        {telemetry.enabled && (
          <Script
            id="sentinel-sdk"
            src={telemetry.scriptUrl}
            data-project-id={telemetry.projectId}
            data-key={telemetry.publicKey}
            data-ingest-key={telemetry.publicKey}
            data-api-url={telemetry.origin}
            data-service={telemetry.serviceName}
            strategy="afterInteractive"
          />
        )}
      </body>
    </html>
  );
}
