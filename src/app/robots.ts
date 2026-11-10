import type { MetadataRoute } from "next";

export default function robots(): MetadataRoute.Robots {
  const baseUrl = process.env.NEXT_PUBLIC_APP_URL || "https://veydris.onrender.com";

  return {
    rules: {
      userAgent: "*",
      allow: ["/", "/dashboard/api-docs", "/login", "/.well-known/security.txt"],
      disallow: ["/api/", "/dashboard/settings", "/dashboard/targets"],
    },
    sitemap: `${baseUrl}/sitemap.xml`,
  };
}
