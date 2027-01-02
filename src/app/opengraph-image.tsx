import React from "react";
import { ImageResponse } from "next/og";
import { BRAND, EDITORIAL_COLORS as color } from "@/config/brand";
import { PUBLIC_SOCIAL_CARD } from "@/config/discovery";

export const alt = PUBLIC_SOCIAL_CARD.alt;
export const size = { width: PUBLIC_SOCIAL_CARD.width, height: PUBLIC_SOCIAL_CARD.height };
export const contentType = "image/png";

export function createBrandSocialCard(): ImageResponse {
  return new ImageResponse(
    <div style={{
      width: "100%", height: "100%", display: "flex", flexDirection: "column",
      justifyContent: "space-between", background: color.paper, color: color.ink,
      fontFamily: "sans-serif", padding: "56px 68px", borderTop: `12px solid ${color.accent}`,
    }}>
      <div style={{ display: "flex", alignItems: "center", gap: 16 }}>
        <svg width="50" height="50" viewBox="0 0 32 32">
          <rect width="32" height="32" rx="7" fill={color.cobalt} />
          <path d="M6 10h5l5 10 6-12h5l-9 17h-4z" fill="white" />
          <path d="M6 6h5v2H6z" fill={color.accent} />
        </svg>
        <span style={{ fontWeight: 800, fontSize: 32 }}>{BRAND.name}</span>
      </div>
      <div style={{ display: "flex", flexDirection: "column", fontSize: 92, fontWeight: 800, letterSpacing: "-0.045em", lineHeight: 1.05 }}>
        <span>{BRAND.motto[0]}</span>
        <span style={{ color: color.cobalt }}>{BRAND.motto[1]}</span>
      </div>
      <div style={{ display: "flex", justifyContent: "space-between", fontSize: 23, color: color.muted }}>
        <span>{BRAND.descriptor}</span>
        <span>{new URL(BRAND.productionUrl).host}</span>
      </div>
    </div>,
    { ...size, headers: { "Cache-Control": "public, max-age=86400, no-transform" } },
  );
}

export default function OpenGraphImage() {
  return createBrandSocialCard();
}
