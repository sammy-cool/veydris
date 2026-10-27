"use client";

import React, { useContext, useState, useRef, useEffect } from "react";
import { useRouter } from "next/navigation";
import Link from "next/link";
import { Search, Bell, Plus, Menu, ShieldAlert, ArrowRight, X } from "lucide-react";
import { Button } from "@/components/ui/Button";
import { MobileNavContext } from "./DashboardShell";

interface TopHeaderProps {
  onNewScanClick?: () => void;
  title?: string;
  description?: string;
}

export function TopHeader({ onNewScanClick, title = "Security Dashboard", description }: TopHeaderProps) {
  const router = useRouter();
  const { toggleMobileMenu } = useContext(MobileNavContext);
  const [searchQuery, setSearchQuery] = useState("");
  const [showNotifications, setShowNotifications] = useState(false);
  const notifRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const handleClickOutside = (e: MouseEvent) => {
      if (notifRef.current && !notifRef.current.contains(e.target as Node)) {
        setShowNotifications(false);
      }
    };
    if (showNotifications) {
      document.addEventListener("mousedown", handleClickOutside);
    }
    return () => document.removeEventListener("mousedown", handleClickOutside);
  }, [showNotifications]);

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (searchQuery.trim()) {
      router.push(`/dashboard/vulnerabilities?q=${encodeURIComponent(searchQuery.trim())}`);
    }
  };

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
        <form onSubmit={handleSearchSubmit} className="relative hidden md:block">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search CVEs or endpoints... (↵)"
            className="w-56 lg:w-64 h-9 pl-9 pr-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-brand-500 transition-colors"
          />
        </form>

        {/* Notifications Popover */}
        <div className="relative" ref={notifRef}>
          <button
            onClick={() => setShowNotifications(!showNotifications)}
            title="Security Notifications"
            className="relative w-9 h-9 rounded-lg bg-navy-950 border border-navy-800 flex items-center justify-center text-slate-400 hover:text-white transition-colors"
          >
            <Bell className="w-4 h-4" />
            <span className="absolute top-2 right-2 w-1.5 h-1.5 bg-brand-500 rounded-full animate-ping"></span>
            <span className="absolute top-2 right-2 w-1.5 h-1.5 bg-brand-500 rounded-full"></span>
          </button>

          {showNotifications && (
            <div className="absolute right-0 mt-2 w-80 sm:w-96 rounded-xl bg-navy-900 border border-navy-750 shadow-2xl p-4 z-50 space-y-3">
              <div className="flex items-center justify-between pb-2 border-b border-navy-800">
                <div className="flex items-center gap-2">
                  <ShieldAlert className="w-4 h-4 text-brand-400" />
                  <span className="text-xs font-semibold text-white">Active Security Notifications</span>
                </div>
                <button
                  onClick={() => setShowNotifications(false)}
                  className="text-slate-400 hover:text-white"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              </div>

              <div className="space-y-2 text-xs">
                <div className="p-2.5 rounded-lg bg-red-950/30 border border-red-500/20 space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-red-300">CRITICAL Injection Alert</span>
                    <span className="text-[10px] text-slate-400 font-mono">10m ago</span>
                  </div>
                  <p className="text-[11px] text-slate-300">SQL injection reflection detected in search query parameter.</p>
                </div>

                <div className="p-2.5 rounded-lg bg-orange-950/30 border border-orange-500/20 space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-orange-300">HIGH Header Misconfiguration</span>
                    <span className="text-[10px] text-slate-400 font-mono">45m ago</span>
                  </div>
                  <p className="text-[11px] text-slate-300">Missing Content-Security-Policy header on production gateway.</p>
                </div>

                <div className="p-2.5 rounded-lg bg-navy-950 border border-navy-800 space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-brand-300">DAST Scan Completed</span>
                    <span className="text-[10px] text-slate-400 font-mono">1h ago</span>
                  </div>
                  <p className="text-[11px] text-slate-400">OWASP Top 10 automated heuristic probe finished with 0 fatal errors.</p>
                </div>
              </div>

              <div className="pt-2 border-t border-navy-800 text-center">
                <Link
                  href="/dashboard/vulnerabilities"
                  onClick={() => setShowNotifications(false)}
                  className="text-xs text-brand-400 hover:text-brand-300 font-semibold inline-flex items-center gap-1"
                >
                  <span>Open Findings Triage Console</span>
                  <ArrowRight className="w-3 h-3" />
                </Link>
              </div>
            </div>
          )}
        </div>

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
