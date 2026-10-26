"use client";

import React, { useContext } from "react";
import { Search, Bell, Plus, Menu } from "lucide-react";
import { Button } from "@/components/ui/Button";
import { MobileNavContext } from "./DashboardShell";

interface TopHeaderProps {
  onNewScanClick?: () => void;
  title?: string;
  description?: string;
}

export function TopHeader({ onNewScanClick, title = "Security Dashboard", description }: TopHeaderProps) {
  const { toggleMobileMenu } = useContext(MobileNavContext);

  return (
    <header className="h-16 bg-navy-900 border-b border-navy-800 px-4 sm:px-6 flex items-center justify-between sticky top-0 z-20">
      {/* Title & Context & Mobile Hamburger Trigger */}
      <div className="flex items-center gap-3">
        <button
          onClick={toggleMobileMenu}
          className="md:hidden text-slate-400 hover:text-white p-1.5 rounded-lg hover:bg-navy-800 transition-colors"
          title="Toggle Navigation Menu"
        >
          <Menu className="w-5 h-5" />
        </button>

        <div>
          <h1 className="text-sm sm:text-base font-semibold text-white tracking-tight">{title}</h1>
          {description && <p className="text-[11px] sm:text-xs text-slate-400 hidden sm:block">{description}</p>}
        </div>
      </div>

      {/* Action Strip */}
      <div className="flex items-center gap-2 sm:gap-3">
        {/* Quick Search */}
        <div className="relative hidden md:block">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            placeholder="Search targets or CVEs..."
            className="w-56 lg:w-64 h-9 pl-9 pr-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-brand-500 transition-colors"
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
          <Button size="sm" variant="primary" onClick={onNewScanClick} className="gap-1.5 text-xs h-9 px-3">
            <Plus className="w-4 h-4" />
            <span className="hidden xs:inline">New Scan</span>
          </Button>
        )}
      </div>
    </header>
  );
}
