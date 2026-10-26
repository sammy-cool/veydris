"use client";

import React from "react";
import { Search, Bell, Plus, ShieldCheck } from "lucide-react";
import { Button } from "@/components/ui/Button";

interface TopHeaderProps {
  onNewScanClick?: () => void;
  title?: string;
  description?: string;
}

export function TopHeader({ onNewScanClick, title = "Security Dashboard", description }: TopHeaderProps) {
  return (
    <header className="h-16 bg-navy-900 border-b border-navy-800 px-6 flex items-center justify-between sticky top-0 z-20">
      {/* Title & Context */}
      <div>
        <h1 className="text-base font-semibold text-white tracking-tight">{title}</h1>
        {description && <p className="text-xs text-slate-400">{description}</p>}
      </div>

      {/* Action Strip */}
      <div className="flex items-center gap-3">
        {/* Quick Search */}
        <div className="relative hidden md:block">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            placeholder="Search targets or CVEs..."
            className="w-64 h-9 pl-9 pr-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-brand-500 transition-colors"
          />
        </div>

        {/* Notifications */}
        <button
          title="Security Notifications"
          className="relative w-9 h-9 rounded-lg bg-navy-950 border border-navy-800 flex items-center justify-center text-slate-400 hover:text-white transition-colors"
        >
          <Bell className="w-4 h-4" />
          <span className="absolute top-2 right-2 w-1.5 h-1.5 bg-brand-500 rounded-full"></span>
        </button>

        {/* New Scan Action Button */}
        {onNewScanClick && (
          <Button size="sm" variant="primary" onClick={onNewScanClick} className="gap-1.5">
            <Plus className="w-4 h-4" />
            <span>New Scan</span>
          </Button>
        )}
      </div>
    </header>
  );
}
