"use client";

import React from "react";
import { BRAND } from "@/config/brand";

interface BrandLogoProps {
  subtitle?: string;
  badge?: string;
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
export function BrandLogo({ subtitle, badge, size = "md" }: BrandLogoProps) {
  return (
    <div className="flex items-center gap-3">
      <div
        className={`${BOX_SIZE_MAP[size]} rounded-lg bg-gradient-to-br from-brand-500 to-brand-700 flex items-center justify-center shadow-md shadow-brand-500/20`}
      >
        <span className="text-white font-extrabold tracking-tighter">{BRAND.shortMark}</span>
      </div>
      <div className="flex flex-col">
        <span className="text-base sm:text-lg font-bold text-white tracking-tight flex items-center gap-1.5">
          {BRAND.name}
          {badge && (
            <span className="text-[10px] font-semibold text-brand-400 bg-brand-500/10 px-1.5 py-0.2 rounded border border-brand-500/20">
              {badge}
            </span>
          )}
        </span>
        {subtitle && <span className="text-[10px] text-slate-400 font-mono">{subtitle}</span>}
      </div>
    </div>
  );
}
