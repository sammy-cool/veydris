import type { MetadataRoute } from "next";
import { BRAND, EDITORIAL_COLORS } from "@/config/brand";
import { PUBLIC_POSITIONING } from "@/config/public-capabilities";

export default function manifest(): MetadataRoute.Manifest {
  return {
    name: BRAND.name,
    short_name: BRAND.name,
    description: PUBLIC_POSITIONING.description,
    start_url: "/",
    display: "browser",
    background_color: EDITORIAL_COLORS.paper,
    theme_color: EDITORIAL_COLORS.paper,
    icons: [{ src: BRAND.logoPath, sizes: "any", type: "image/svg+xml" }],
  };
}
