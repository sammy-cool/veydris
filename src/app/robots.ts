import type { MetadataRoute } from "next";
import { BRAND } from "@/config/brand";

export default function robots(): MetadataRoute.Robots {
  const baseUrl = BRAND.productionUrl;

  return {
    rules: {
      userAgent: "*",
      allow: ["/", "/login", "/register", "/.well-known/security.txt"],
      disallow: [
        "/api/",
        "/reset-password",
        "/dashboard/",
        "/dashboard/targets",
        "/dashboard/scans",
        "/dashboard/vulnerabilities",
        "/dashboard/compliance",
        "/dashboard/analytics",
        "/dashboard/audit-logs",
        "/dashboard/code-analysis",
        "/dashboard/remediation",
        "/dashboard/reports",
        "/dashboard/stress-test",
        "/dashboard/supply-chain",
        "/dashboard/api-docs",
        "/dashboard/settings",
      ],
    },
    sitemap: `${baseUrl}/sitemap.xml`,
  };
}
