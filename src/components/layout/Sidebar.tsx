"use client";

import React, { useState, useEffect } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  LayoutDashboard,
  ShieldAlert,
  Globe,
  Radio,
  FileText,
  Settings,
  LogOut,
  Zap,
  Code2,
  Terminal,
  Award,
  PackageCheck,
  X,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { BRAND } from "@/config/brand";
import { BrandLogo } from "@/components/ui/BrandLogo";

const navigationItems = [
  { name: "Overview", href: "/dashboard", icon: LayoutDashboard },
  { name: "Vulnerabilities", href: "/dashboard/vulnerabilities", icon: ShieldAlert },
  { name: "Targets", href: "/dashboard/targets", icon: Globe },
  { name: "Scans", href: "/dashboard/scans", icon: Radio },
  { name: "Code Quality & SAST", href: "/dashboard/code-analysis", icon: Code2 },
  { name: "SBOM & Supply Chain", href: "/dashboard/supply-chain", icon: PackageCheck },
  { name: "Traffic Simulation", href: "/dashboard/stress-test", icon: Zap },
  { name: "Compliance & Audits", href: "/dashboard/compliance", icon: Award },
  { name: "Reports", href: "/dashboard/reports", icon: FileText },
  { name: "API Reference", href: "/dashboard/api-docs", icon: Terminal },
  { name: "Settings", href: "/dashboard/settings", icon: Settings },
];

interface SidebarProps {
  mobileOpen?: boolean;
  onCloseMobile?: () => void;
}

export function Sidebar({ mobileOpen, onCloseMobile }: SidebarProps) {
  const pathname = usePathname();
  const [currentUser, setCurrentUser] = useState({
    name: "Security Admin",
    email: BRAND.defaultAdminEmail,
    initials: "SA",
  });

  useEffect(() => {
    if (!mobileOpen || !onCloseMobile) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        onCloseMobile();
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [mobileOpen, onCloseMobile]);

  useEffect(() => {
    try {
      const stored = localStorage.getItem("veydris_user");
      if (stored) {
        const u = JSON.parse(stored);
        if (u.name) {
          const parts = u.name.trim().split(/\s+/).filter(Boolean);
          const initials =
            parts.length > 1
              ? `${parts[0][0]}${parts[1][0]}`.toUpperCase()
              : (parts[0] || u.name).slice(0, 2).toUpperCase();
          setCurrentUser({
            name: u.name,
            email: u.email || BRAND.defaultAdminEmail,
            initials,
          });
        }
      }
    } catch {}
  }, []);

  const handleLogout = async () => {
    try {
      localStorage.removeItem("veydris_user");
      await fetch("/api/auth/session", { method: "DELETE" }).catch(() => null);
    } catch {}
    window.location.href = "/login";
  };

  const content = (
    <div className="flex flex-col h-full">
      {/* Brand Header */}
      <div className="h-16 flex items-center justify-between px-6 border-b border-navy-800">
        <BrandLogo subtitle="SecOps Console" size="sm" />

        {/* Mobile Close Button */}
        {onCloseMobile && (
          <button
            onClick={onCloseMobile}
            aria-label="Close mobile navigation menu"
            className="md:hidden text-slate-400 hover:text-white min-h-[44px] min-w-[44px] flex items-center justify-center rounded-lg hover:bg-navy-800"
          >
            <X className="w-5 h-5" />
          </button>
        )}
      </div>

      {/* Navigation List */}
      <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto">
        <div className="px-3 pb-2 text-[11px] font-semibold text-slate-400 uppercase tracking-wider">
          Security Suite
        </div>
        {navigationItems.map((item) => {
          const isActive =
            item.href === "/dashboard"
              ? pathname === "/dashboard"
              : pathname.startsWith(item.href);

          return (
            <Link
              key={item.name}
              href={item.href}
              onClick={onCloseMobile}
              className={cn(
                "flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-all group",
                isActive
                  ? "bg-brand-600 text-white shadow-sm shadow-brand-500/20 font-semibold"
                  : "text-slate-400 hover:text-white hover:bg-navy-850"
              )}
            >
              <item.icon
                className={cn(
                  "w-4 h-4 transition-colors",
                  isActive ? "text-white" : "text-slate-400 group-hover:text-white"
                )}
              />
              <span>{item.name}</span>
            </Link>
          );
        })}
      </nav>

      {/* Telemetry Status Banner */}
      <div className="p-3 mx-3 mb-3 rounded-lg bg-navy-900 border border-navy-800 space-y-1.5">
        <div className="flex items-center justify-between text-xs font-medium text-slate-300">
          <span className="flex items-center gap-1.5">
            <span className="relative flex h-2 w-2">
              <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75"></span>
              <span className="relative inline-flex rounded-full h-2 w-2 bg-emerald-500"></span>
            </span>
            DAST Engine
          </span>
          <span className="text-[10px] text-emerald-400 font-semibold">Active</span>
        </div>
        <p className="text-[11px] text-slate-400">Continuous heuristics enabled</p>
      </div>

      {/* User Footer */}
      <div className="p-4 border-t border-navy-800 flex items-center justify-between bg-navy-950/60">
        <div className="flex items-center gap-3 min-w-0">
          <div className="w-8 h-8 rounded-full bg-navy-800 border border-navy-700 flex items-center justify-center text-xs font-bold text-brand-400 flex-shrink-0">
            {currentUser.initials}
          </div>
          <div className="flex flex-col min-w-0 truncate">
            <span className="text-xs font-semibold text-white truncate">{currentUser.name}</span>
            <span className="text-[10px] text-slate-400 truncate">{currentUser.email}</span>
          </div>
        </div>
        <button
          onClick={handleLogout}
          title="Sign out of console"
          aria-label="Sign out of console"
          className="text-slate-400 hover:text-red-400 min-h-[44px] min-w-[44px] flex items-center justify-center rounded-lg hover:bg-navy-850 transition-colors flex-shrink-0"
        >
          <LogOut className="w-4 h-4" />
        </button>
      </div>
    </div>
  );

  return (
    <>
      {/* Desktop Persistent Sidebar */}
      <aside className="hidden md:flex w-64 bg-navy-950 border-r border-navy-800 flex-col fixed inset-y-0 z-30 select-none">
        {content}
      </aside>

      {/* Mobile Slide-Out Drawer & Backdrop */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 md:hidden">
          <div
            className="fixed inset-0 bg-navy-950/80 backdrop-blur-sm transition-opacity"
            onClick={onCloseMobile}
          />
          <aside
            role="dialog"
            aria-modal="true"
            aria-label="Navigation menu"
            className="fixed inset-y-0 left-0 w-64 bg-navy-950 border-r border-navy-800 flex flex-col z-50 shadow-2xl animate-in slide-in-from-left duration-200"
          >
            {content}
          </aside>
        </div>
      )}
    </>
  );
}
