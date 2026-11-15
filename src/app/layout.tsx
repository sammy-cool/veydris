import type { Metadata, Viewport } from "next";
import Script from "next/script";
import "./globals.css";

export const viewport: Viewport = {
  themeColor: "#0b0f19",
  width: "device-width",
  initialScale: 1,
  maximumScale: 5,
};

export const metadata: Metadata = {
  title: "Veydris | Autonomous DevSecOps & Attack Surface Management",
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
  authors: [{ name: "Veydris Security Team" }],
  openGraph: {
    title: "Veydris — Autonomous DevSecOps & Attack Surface Management",
    description:
      "Enterprise vulnerability triage, AST-based SAST analysis, automated crawler spidering, and FIRST CVSS v3.1 risk computation.",
    type: "website",
    locale: "en_US",
    siteName: "Veydris Security",
  },
  twitter: {
    card: "summary_large_image",
    title: "Veydris | DevSecOps & Attack Surface Intelligence",
    description:
      "Zero-cost continuous DAST scanning, AST SAST analysis, and CVSS v3.1 risk computation.",
  },
};

const jsonLd = {
  "@context": "https://schema.org",
  "@type": "SoftwareApplication",
  name: "Veydris",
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
  return (
    <html lang="en" className="dark">
      <head>
        <script
          type="application/ld+json"
          dangerouslySetInnerHTML={{ __html: JSON.stringify(jsonLd) }}
        />
      </head>
      <body className="min-h-screen bg-navy-950 text-slate-100 antialiased selection:bg-brand-500 selection:text-white overflow-x-hidden">
        {children}
        {/* Sentinel Real-Time Performance & Security Telemetry Monitoring */}
        <Script
          src="https://sentinel-e73v.onrender.com/sdk/sentinel.js"
          data-project-id="proj-1794773022145"
          data-key="snt_production_7d7b7db7258c45"
          data-service="veydris"
          strategy="afterInteractive"
        />
      </body>
    </html>
  );
}
