import type { MetadataRoute } from "next";
import { BRAND } from "@/config/brand";

export default function robots(): MetadataRoute.Robots {
  const baseUrl = BRAND.productionUrl;

  return {
    rules: {
      userAgent: "*",
      allow: ["/", "/dashboard/api-docs", "/login", "/register", "/.well-known/security.txt"],
      disallow: [
        "/api/",
        "/dashboard/targets",
        "/dashboard/scans",
        "/dashboard/vulnerabilities",
        "/dashboard/compliance",
        "/dashboard/analytics",
        "/dashboard/audit-logs",
        "/dashboard/code-analysis",
        "/dashboard/remediation",
        "/dashboard/reports",
        "/dashboard/settings",
      ],
    },
    sitemap: `${baseUrl}/sitemap.xml`,
  };
}
