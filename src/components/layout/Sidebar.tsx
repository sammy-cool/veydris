"use client";

import React, { useCallback, useState, useRef } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { ChevronUp, Compass, LogOut, Shield, X } from "lucide-react";
import { cn } from "@/lib/utils";
import { ROLE_CAPABILITIES } from "@/config/rbac";
import { DASHBOARD_NAV_ITEMS } from "@/config/navigation";
import { BrandLogo } from "@/components/ui/BrandLogo";
import { useDialogLifecycle } from "@/hooks/useDialogLifecycle";
import { useCurrentUser } from "@/hooks/useCurrentUser";

const navigationItems = DASHBOARD_NAV_ITEMS;

interface SidebarProps {
  mobileOpen?: boolean;
  onCloseMobile?: () => void;
}

export function Sidebar({ mobileOpen, onCloseMobile }: SidebarProps) {
  const pathname = usePathname();
  const mobileDrawerRef = useRef<HTMLElement>(null);
  const handleCloseMobile = useCallback(() => {
    onCloseMobile?.();
  }, [onCloseMobile]);
  useDialogLifecycle(Boolean(mobileOpen && onCloseMobile), handleCloseMobile, mobileDrawerRef);

  const currentUser = useCurrentUser();
  const [showRoleDetails, setShowRoleDetails] = useState(false);
  const [logoutError, setLogoutError] = useState<string | null>(null);
  const roleSpec = ROLE_CAPABILITIES[currentUser.role];

  const handleLogout = async () => {
    setLogoutError(null);
    try {
      const res = await fetch("/api/auth/session", { method: "DELETE" });
      if (!res.ok) {
        const data = await res.json().catch(() => null);
        setLogoutError(data?.error || `Sign out failed (HTTP ${res.status}).`);
        return;
      }
      try {
        localStorage.removeItem("veydris_user");
      } catch {
        // The server has ended the session; optional storage must not block navigation.
      }
      window.location.assign("/login");
    } catch {
      setLogoutError("Network error during sign out. Please retry.");
    }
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
      <nav aria-label="SecOps console navigation" className="flex-1 px-3 py-4 space-y-1 overflow-y-auto">
        <div className="mx-1 mb-3 px-2.5 py-2 rounded-lg bg-navy-900/90 border border-navy-800 flex items-center justify-between gap-2">
          <div className="min-w-0">
            <div className="text-[10px] uppercase tracking-wider text-slate-400 font-semibold">
              Workspace
            </div>
            <div className="text-xs font-semibold text-white truncate">
              {currentUser.workspaceName || "Security Workspace"}
            </div>
          </div>
          <span className="px-1.5 py-0.5 rounded text-[10px] font-mono font-bold bg-brand-500/15 text-brand-300 border border-brand-500/30 shrink-0">
            {currentUser.plan || "FREE"}
          </span>
        </div>

        <div className="px-3 pb-2 text-[11px] font-semibold text-slate-400 uppercase tracking-wider">
          Security Suite
        </div>
        {navigationItems.map((item) => {
          const isActive =
            item.href === "/dashboard"
              ? pathname === "/dashboard"
              : pathname === item.href || pathname.startsWith(`${item.href}/`);

          return (
            <Link
              key={item.name}
              href={item.href}
              aria-current={pathname === item.href ? "page" : undefined}
              onClick={onCloseMobile}
              className={cn(
                "flex items-center gap-3 px-3 py-2.5 min-h-[44px] rounded-lg text-sm font-medium transition-all group",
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

      {/* Quickstart Guide Re-Trigger + Telemetry Status Banner */}
      <div className="px-3 mb-2">
        <button
          type="button"
          onClick={() => {
            onCloseMobile?.();
            window.dispatchEvent(new CustomEvent("veydris:open-onboarding"));
          }}
          className="w-full flex items-center justify-between gap-2 px-3 py-2 min-h-[44px] rounded-lg bg-brand-500/10 hover:bg-brand-500/20 border border-brand-500/25 text-xs font-medium text-brand-300 hover:text-white transition-colors"
        >
          <span className="flex items-center gap-2">
            <Compass className="w-4 h-4 text-brand-400 shrink-0" />
            <span>Quickstart Guide</span>
          </span>
          <span className="text-[10px] font-mono text-brand-400">4 Steps</span>
        </button>
      </div>

      {/* Telemetry Status Banner */}
      <div className="p-3 mx-3 mb-2 rounded-lg bg-navy-900 border border-navy-800 space-y-1.5">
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

      {/* Live RBAC Role Permissions Drawer (On Demand) */}
      {showRoleDetails && (
        <div className="mx-3 mb-2 p-3 rounded-lg bg-navy-900 border border-navy-700 space-y-1.5 text-[11px]">
          <div className="font-semibold text-white flex items-center gap-1.5">
            <Shield className="w-3.5 h-3.5 text-brand-400" />
            <span>{roleSpec.title}</span>
          </div>
          <ul className="space-y-1 text-slate-300 list-disc pl-4">
            {roleSpec.permissions.map((perm) => (
              <li key={perm} className="leading-snug">{perm}</li>
            ))}
          </ul>
        </div>
      )}

      {/* User Footer with Live RBAC Role Badge */}
      {logoutError && (
        <div role="alert" className="mx-3 mb-2 px-2.5 py-1.5 rounded bg-rose-950/60 border border-rose-500/30 text-[11px] text-rose-300">
          {logoutError}
        </div>
      )}
      <div className="p-4 border-t border-navy-800 flex items-center justify-between gap-2 bg-navy-950/60">
        <button
          type="button"
          onClick={() => setShowRoleDetails((prev) => !prev)}
          aria-expanded={showRoleDetails}
          title="Inspect your assigned RBAC permissions"
          className="flex items-center gap-2.5 min-w-0 min-h-[44px] text-left rounded-lg hover:bg-navy-850/70 p-1.5 -m-1 transition-colors flex-1"
        >
          <div className="w-8 h-8 rounded-full bg-navy-800 border border-navy-700 flex items-center justify-center text-xs font-bold text-brand-400 flex-shrink-0">
            {currentUser.initials}
          </div>
          <div className="flex flex-col min-w-0 flex-1">
            <div className="flex items-center gap-1.5 min-w-0">
              <span className="text-xs font-semibold text-white truncate">{currentUser.name}</span>
              <span
                className={cn(
                  "px-1.5 py-0.2 rounded text-[9px] font-mono font-bold border flex-shrink-0",
                  roleSpec.badgeClasses
                )}
              >
                {currentUser.role}
              </span>
            </div>
            <span className="text-[10px] text-slate-400 truncate flex items-center gap-1">
              <span className="truncate">{currentUser.email}</span>
              <ChevronUp
                className={cn(
                  "w-3 h-3 flex-shrink-0 transition-transform",
                  showRoleDetails ? "rotate-180" : ""
                )}
              />
            </span>
          </div>
        </button>
        <button
          type="button"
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
            ref={mobileDrawerRef}
            tabIndex={-1}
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
