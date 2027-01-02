/**
 * Centralized Single Source of Truth for Veydris Brand, Logo, URLs, and Metadata.
 * Update this file to rebrand or point to a new production domain across UI, APIs, SEO, CLI, and SARIF.
 */
export const BRAND = {
  name: "Veydris",
  logoPath: "/icon.svg",
  motto: ["Check your site.", "Verify the fix."],
  searchTitle: "Veydris | Open-source Website Release Checks",
  descriptor: "Open-source website release checks",
  category: "Website Engineering & Release Readiness Platform",
  productionUrl: process.env.NEXT_PUBLIC_APP_URL || "https://veydris.onrender.com",
  productionHost: "veydris.onrender.com",
  githubRepoUrl: "https://github.com/sammy-cool/veydris",
  githubSecurityAdvisoryUrl: "https://github.com/sammy-cool/veydris/security/advisories/new",
  dockerImage: "ghcr.io/sammy-cool/veydris:latest",
  securityEmail: "priyanshu.alt191@gmail.com",
  defaultAdminEmail: "admin@veydris.local",
} as const;

export const EDITORIAL_COLORS = {
  paper: "#FAF9F6",
  cobalt: "#2548D8",
  accent: "#E76F51",
  ink: "#191817",
  muted: "#575653",
} as const;
