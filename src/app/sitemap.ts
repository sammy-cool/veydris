import type { MetadataRoute } from "next";
import { BRAND } from "@/config/brand";

export default function sitemap(): MetadataRoute.Sitemap {
  const baseUrl = BRAND.productionUrl;

  return [
    {
      url: baseUrl,
      priority: 1.0,
    },
  ];
}
