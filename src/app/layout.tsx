import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Veydris | Continuous Web Security & Vulnerability Management",
  description:
    "Automated attack surface management, continuous DAST scanning, and enterprise vulnerability triage with zero external cost.",
  icons: {
    icon: "/favicon.ico",
  },
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen bg-navy-950 text-slate-100 antialiased selection:bg-brand-500 selection:text-white">
        {children}
      </body>
    </html>
  );
}
