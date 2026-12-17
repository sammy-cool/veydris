import type { MetadataRoute } from "next";
import { PUBLIC_PAGES, publicUrl } from "@/config/discovery";

export default function sitemap(): MetadataRoute.Sitemap {
  return Object.values(PUBLIC_PAGES).map((page) => ({ url: publicUrl(page.path) }));
}
