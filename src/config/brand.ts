/**
 * Centralized Single Source of Truth for AegisOps Brand, Logo, URLs, and Metadata.
 * Update this file to rebrand or point to a new production domain across UI, APIs, SEO, CLI, and SARIF.
 */
export const BRAND = {
  name: "AegisOps",
  shortMark: "A",
  logoPath: "/icon.svg",
  tagline: "Autonomous DevSecOps & Attack Surface Security Platform",
  productionUrl: process.env.NEXT_PUBLIC_APP_URL || "https://veydris.onrender.com",
  productionHost: "veydris.onrender.com",
  githubRepoUrl: "https://github.com/sammy-cool/veydris",
  githubSecurityAdvisoryUrl: "https://github.com/sammy-cool/veydris/security/advisories/new",
  dockerImage: "ghcr.io/sammy-cool/veydris:latest",
  securityEmail: "security@veydris.onrender.com",
  defaultAdminEmail: "admin@aegisops.local",
} as const;
