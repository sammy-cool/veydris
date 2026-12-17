import type { MetadataRoute } from "next";
import { publicUrl } from "@/config/discovery";

export default function robots(): MetadataRoute.Robots {
  return {
    rules: {
      userAgent: "*",
      allow: ["/", "/.well-known/security.txt"],
      disallow: [
        "/api/",
        "/login",
        "/register",
        "/reset-password",
        "/dashboard",
        "/dashboard/",
        "/dashboard/targets",
        "/dashboard/scans",
        "/dashboard/vulnerabilities",
        "/dashboard/compliance",
        "/dashboard/code-analysis",
        "/dashboard/reports",
        "/dashboard/stress-test",
        "/dashboard/supply-chain",
        "/dashboard/api-docs",
        "/dashboard/settings",
      ],
    },
    sitemap: publicUrl("/sitemap.xml"),
  };
}
