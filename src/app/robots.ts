import type { MetadataRoute } from "next";
import { BRAND } from "@/config/brand";

export default function robots(): MetadataRoute.Robots {
  const baseUrl = BRAND.productionUrl;

  return {
    rules: {
      userAgent: "*",
      allow: ["/", "/dashboard/api-docs", "/login", "/.well-known/security.txt"],
      disallow: ["/api/", "/dashboard/settings", "/dashboard/targets"],
    },
    sitemap: `${baseUrl}/sitemap.xml`,
  };
}
