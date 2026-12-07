import React from "react";
import { ImageResponse } from "next/og";
import { BRAND } from "@/config/brand";

export const alt = `${BRAND.name} — ${BRAND.tagline}`;
export const size = { width: 1200, height: 630 };
export const contentType = "image/png";

const PILLARS = [
  "DAST & Web Spider",
  "AST SAST & Secrets",
  "CycloneDX SBOM & KEV",
  "BAS & WAF Patching",
  "SOC 2 / ISO / HIPAA",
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
                {BRAND.productionHost}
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
            100% Free & Open Source • Zero CC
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
            Autonomous AppSec, Code SAST &amp; Attack Surface Defense
          </div>
          <div style={{ fontSize: "22px", lineHeight: 1.45, color: "#cbd5e1" }}>
            Continuous DAST probing, TypeScript AST &amp; Secret scanning, polyglot CycloneDX SBOM auditing,
            and compliance readiness in one isolated multi-tenant console.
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
    { ...size }
  );
}

export default function OpenGraphImage() {
  return createBrandSocialCard();
}
