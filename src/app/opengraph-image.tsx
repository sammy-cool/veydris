import React from "react";
import { ImageResponse } from "next/og";
import { BRAND } from "@/config/brand";
import { PUBLIC_SOCIAL_CARD } from "@/config/discovery";
import { PUBLIC_POSITIONING } from "@/config/public-capabilities";

export const alt = PUBLIC_SOCIAL_CARD.alt;
export const size = { width: PUBLIC_SOCIAL_CARD.width, height: PUBLIC_SOCIAL_CARD.height };
export const contentType = "image/png";

const PILLARS = [
  "Source analysis",
  "Dependency review",
  "Finding triage",
  "Performance evidence",
] as const;

export function createBrandSocialCard(): ImageResponse {
  return new ImageResponse(
    (
      <div
        style={{
          width: "100%",
          height: "100%",
          display: "flex",
          flexDirection: "column",
          justifyContent: "space-between",
          padding: "56px 64px",
          background: "linear-gradient(135deg, #060913 0%, #0b132b 55%, #111c3a 100%)",
          color: "#f8fafc",
          fontFamily: "sans-serif",
          border: "2px solid #1e293b",
        }}
      >
        {/* Top Brand Pill */}
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
          <div style={{ display: "flex", alignItems: "center", gap: "16px" }}>
            <div
              style={{
                width: "52px",
                height: "52px",
                borderRadius: "12px",
                background: "linear-gradient(135deg, #2563eb 0%, #06b6d4 100%)",
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
                fontSize: "28px",
                fontWeight: 800,
                color: "#ffffff",
              }}
            >
              {BRAND.shortMark}
            </div>
            <div style={{ display: "flex", flexDirection: "column" }}>
              <span style={{ fontSize: "28px", fontWeight: 800, letterSpacing: "-0.02em" }}>
                {BRAND.name}
              </span>
              <span style={{ fontSize: "15px", color: "#38bdf8" }}>
                {new URL(BRAND.productionUrl).host}
              </span>
            </div>
          </div>

          <div
            style={{
              display: "flex",
              padding: "10px 18px",
              borderRadius: "9999px",
              background: "rgba(16, 185, 129, 0.14)",
              border: "1px solid rgba(16, 185, 129, 0.45)",
              color: "#34d399",
              fontSize: "16px",
              fontWeight: 700,
            }}
          >
            MIT licensed · Open source
          </div>
        </div>

        {/* Hero Headline */}
        <div style={{ display: "flex", flexDirection: "column", gap: "18px", maxWidth: "960px" }}>
          <div
            style={{
              fontSize: "54px",
              fontWeight: 800,
              lineHeight: 1.12,
              letterSpacing: "-0.03em",
              color: "#ffffff",
            }}
          >
            {PUBLIC_POSITIONING.title}
          </div>
          <div style={{ fontSize: "22px", lineHeight: 1.45, color: "#cbd5e1" }}>
            {PUBLIC_POSITIONING.description}
          </div>
        </div>

        {/* Bottom Capability Pills */}
        <div style={{ display: "flex", flexWrap: "wrap", gap: "12px" }}>
          {PILLARS.map((label) => (
            <div
              key={label}
              style={{
                display: "flex",
                padding: "10px 18px",
                borderRadius: "10px",
                background: "rgba(30, 41, 59, 0.85)",
                border: "1px solid rgba(56, 189, 248, 0.35)",
                color: "#e2e8f0",
                fontSize: "16px",
                fontWeight: 600,
              }}
            >
              {label}
            </div>
          ))}
        </div>
      </div>
    ),
    {
      ...size,
      // Documentation uses stable image URLs, so updates need to become visible to returning clients.
      headers: { "Cache-Control": "public, max-age=86400, no-transform" },
    }
  );
}

export default function OpenGraphImage() {
  return createBrandSocialCard();
}
