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

function getNotificationCardClasses(severity: string): string {
  if (severity === "CRITICAL") return "bg-red-950/30 border-red-500/20";
  if (severity === "HIGH") return "bg-orange-950/30 border-orange-500/20";
  return "bg-navy-950 border-navy-800";
}

function getNotificationTextClasses(severity: string): string {
  if (severity === "CRITICAL") return "text-red-300";
  if (severity === "HIGH") return "text-orange-300";
  return "text-amber-300";
}

interface NotificationItem {
  id: string;
  severity: string;
  title: string;
  targetName?: string;
  affectedUrl?: string;
}

export function TopHeader({ onNewScanClick, title = "Security Dashboard", description }: TopHeaderProps) {
  const router = useRouter();
  const { toggleMobileMenu } = useContext(MobileNavContext);
  const [searchQuery, setSearchQuery] = useState("");
  const [showNotifications, setShowNotifications] = useState(false);
  const [notifications, setNotifications] = useState<NotificationItem[]>([]);
  const [openVulnCount, setOpenVulnCount] = useState<number>(0);
  const [notifError, setNotifError] = useState<string | null>(null);
  const notifRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const controller = new AbortController();
    fetch("/api/stats", { signal: controller.signal })
      .then((res) => (res.ok ? res.json().catch(() => null) : null))
      .then((data) => {
        if (typeof data?.openVulnerabilities === "number") {
          setOpenVulnCount(data.openVulnerabilities);
        }
      })
      .catch((err) => {
        if (err instanceof Error && err.name === "AbortError") return;
      });
    return () => controller.abort();
  }, []);

  useEffect(() => {
    if (!showNotifications) return;
    const controller = new AbortController();
    setNotifError(null);
    fetch("/api/vulnerabilities?status=OPEN", { signal: controller.signal })
      .then(async (res) => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return res.json();
      })
      .then((data) => {
        if (Array.isArray(data)) {
          setNotifications(data.slice(0, 4));
          setOpenVulnCount(data.length);
        }
      })
      .catch((err) => {
        if (err instanceof Error && err.name === "AbortError") return;
        setNotifError("Unable to load notifications right now.");
      });
    return () => controller.abort();
  }, [showNotifications]);

  useEffect(() => {
    if (!showNotifications) return;
    const handleClickOutside = (e: MouseEvent) => {
      if (notifRef.current && !notifRef.current.contains(e.target as Node)) {
        setShowNotifications(false);
      }
    };
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setShowNotifications(false);
      }
    };
    document.addEventListener("mousedown", handleClickOutside);
    window.addEventListener("keydown", handleKeyDown);
    return () => {
      document.removeEventListener("mousedown", handleClickOutside);
      window.removeEventListener("keydown", handleKeyDown);
    };
  }, [showNotifications]);

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (searchQuery.trim()) {
      router.push(`/dashboard/vulnerabilities?q=${encodeURIComponent(searchQuery.trim())}`);
    }
  };

  return (
    <header className="h-16 bg-navy-900 border-b border-navy-800 px-3 sm:px-6 flex items-center justify-between gap-2 sticky top-0 z-20">
      {/* Title & Context & Mobile Hamburger Trigger */}
      <div className="flex items-center gap-2 sm:gap-3 min-w-0 flex-1">
        <button
          onClick={toggleMobileMenu}
          className="md:hidden text-slate-400 hover:text-white min-h-[44px] min-w-[44px] flex items-center justify-center rounded-lg hover:bg-navy-800 transition-colors shrink-0"
          title="Toggle Navigation Menu"
          aria-label="Toggle Navigation Menu"
        >
          <Menu className="w-5 h-5" />
        </button>

        <div className="min-w-0 flex-1">
          <h1 className="text-sm sm:text-base font-semibold text-white tracking-tight truncate">{title}</h1>
          {description && <p className="text-[11px] sm:text-xs text-slate-400 hidden sm:block truncate">{description}</p>}
        </div>
      </div>

      {/* Action Strip */}
      <div className="flex items-center gap-1.5 sm:gap-3 shrink-0">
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

        {/* Command Palette Trigger */}
        <button
          type="button"
          onClick={() => window.dispatchEvent(new CustomEvent("veydris:open-command-palette"))}
          title="Open Command Palette (Ctrl+K / Cmd+K)"
          aria-label="Open Command Palette"
          className="min-h-[44px] min-w-[44px] sm:min-w-0 sm:h-9 sm:px-2.5 rounded-lg bg-navy-950 border border-navy-800 flex items-center justify-center gap-1.5 text-slate-400 hover:text-white hover:border-navy-700 transition-colors text-xs"
        >
          <Search className="w-3.5 h-3.5 sm:hidden" />
          <span className="hidden sm:inline font-mono text-[11px] text-slate-300">⌘K</span>
        </button>

        {/* Notifications Popover */}
        <div className="relative" ref={notifRef}>
          <button
            type="button"
            onClick={() => setShowNotifications(!showNotifications)}
            title="Security Notifications"
            aria-label="Security Notifications"
            aria-expanded={showNotifications}
            aria-haspopup="dialog"
            className="relative min-h-[44px] min-w-[44px] sm:w-9 sm:h-9 rounded-lg bg-navy-950 border border-navy-800 flex items-center justify-center text-slate-400 hover:text-white transition-colors"
          >
            <Bell className="w-4 h-4" />
            {openVulnCount > 0 && (
              <>
                <span className="absolute top-2 right-2 w-1.5 h-1.5 bg-brand-500 rounded-full animate-ping"></span>
                <span className="absolute top-2 right-2 w-1.5 h-1.5 bg-brand-500 rounded-full"></span>
              </>
            )}
          </button>

          {showNotifications && (
            <div
              role="dialog"
              aria-label="Active Security Notifications"
              className="fixed inset-x-4 top-16 sm:inset-x-auto sm:top-auto sm:absolute sm:right-0 sm:mt-2 sm:w-96 rounded-xl bg-navy-900 border border-navy-750 shadow-2xl p-4 z-50 space-y-3"
            >
              <div className="flex items-center justify-between pb-2 border-b border-navy-800">
                <div className="flex items-center gap-2">
                  <ShieldAlert className="w-4 h-4 text-brand-400" />
                  <span className="text-xs font-semibold text-white">Active Security Notifications</span>
                </div>
                <button
                  type="button"
                  onClick={() => setShowNotifications(false)}
                  aria-label="Close notifications"
                  className="text-slate-400 hover:text-white min-h-[44px] min-w-[44px] sm:min-h-0 sm:min-w-0 flex items-center justify-center p-1 rounded"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              </div>

              <div className="space-y-2 text-xs max-h-72 overflow-y-auto">
                {notifError && (
                  <div className="p-3 text-center text-red-400 text-xs">{notifError}</div>
                )}
                {!notifError && notifications.length === 0 && (
                  <div className="p-3 text-center text-slate-400 text-xs">
                    No active open vulnerabilities. All attack surfaces secure.
                  </div>
                )}
                {!notifError && notifications.length > 0 && notifications.map((vuln) => (
                    <Link
                      key={vuln.id}
                      href={`/dashboard/vulnerabilities?q=${encodeURIComponent(vuln.title)}`}
                      onClick={() => setShowNotifications(false)}
                      className={`block p-2.5 rounded-lg border space-y-1 hover:border-brand-500/40 transition-colors ${getNotificationCardClasses(vuln.severity)}`}
                    >
                      <div className="flex items-center justify-between">
                        <span className={`font-semibold ${getNotificationTextClasses(vuln.severity)}`}>
                          [{vuln.severity}] {vuln.title}
                        </span>
                      </div>
                      <p className="text-[11px] text-slate-400 truncate font-mono">
                        {vuln.targetName || vuln.affectedUrl}
                      </p>
                    </Link>
                  ))}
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
          <Button size="sm" variant="primary" onClick={onNewScanClick} aria-label="New Scan" className="gap-1.5 text-xs min-h-[44px] sm:h-9 px-3">
            <Plus className="w-4 h-4" />
            <span className="hidden sm:inline">New Scan</span>
          </Button>
        )}
      </div>
    </header>
  );
}
