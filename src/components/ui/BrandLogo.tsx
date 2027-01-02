"use client";

import React from "react";
import Image from "next/image";
import { BRAND } from "@/config/brand";

interface BrandLogoProps {
  subtitle?: string;
  light?: boolean;
  size?: "sm" | "md" | "lg";
}

const BOX_SIZE_MAP = {
  sm: "w-8 h-8 text-lg",
  md: "w-9 h-9 text-xl",
  lg: "w-10 h-10 text-xl",
} as const;

/**
 * Centralized Brand Logo & Title component driven by src/config/brand.ts.
 */
export function BrandLogo({ subtitle, light, size = "md" }: BrandLogoProps) {
  return (
    <div className="flex items-center gap-3">
      <Image src={BRAND.logoPath} alt="" width={40} height={40} className={BOX_SIZE_MAP[size]} />
      <div className="flex flex-col">
        <span className={`text-base font-bold tracking-tight sm:text-lg ${light ? "text-editorial-ink" : "text-white"}`}>{BRAND.name}</span>
        {subtitle && <span className="text-[10px] text-slate-400 font-mono">{subtitle}</span>}
      </div>
    </div>
  );
}
