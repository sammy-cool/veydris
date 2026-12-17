import type { Metadata, Viewport } from "next";
import Script from "next/script";
import { getTelemetryConfig } from "@/config/telemetry";
import { PUBLIC_PAGES, publicMetadata, publicUrl, siteVerification } from "@/config/discovery";
import "./globals.css";

export const viewport: Viewport = {
  themeColor: "#0b0f19",
  width: "device-width",
  initialScale: 1,
  maximumScale: 5,
};

export const metadata: Metadata = {
  metadataBase: new URL(publicUrl("/")),
  verification: siteVerification(process.env.GOOGLE_SITE_VERIFICATION, process.env.BING_SITE_VERIFICATION),
  ...publicMetadata(PUBLIC_PAGES.home),
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  const telemetry = getTelemetryConfig();

  return (
    <html lang="en" className="dark">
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
