"use client";

import React, { useCallback, useContext, useState, useRef, useEffect } from "react";
import { useRouter } from "next/navigation";
import Link from "next/link";
import { Search, Bell, Plus, Menu, ShieldAlert, ArrowRight, X, HelpCircle, Radio } from "lucide-react";
import { Button } from "@/components/ui/Button";
import { InfoTooltip } from "@/components/ui/InfoTooltip";
import type { SecurityGlossaryKey } from "@/config/glossary";
import { subscribeWorkspaceEvents } from "@/lib/events/subscribeWorkspaceEvents";
import { MobileNavContext } from "./DashboardShell";

interface TopHeaderProps {
  onNewScanClick?: () => void;
  title?: string;
  description?: string;
  glossaryKey?: SecurityGlossaryKey;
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

interface NotificationScanItem {
  id: string;
  profile: string;
  status: string;
  targetName?: string;
  targetUrl?: string;
  findingsCount: number;
  createdAt: string;
}

export function TopHeader({
  onNewScanClick,
  title = "Security Dashboard",
  description,
  glossaryKey,
}: TopHeaderProps) {
  const router = useRouter();
  const { toggleMobileMenu } = useContext(MobileNavContext);
  const [searchQuery, setSearchQuery] = useState("");
  const [showNotifications, setShowNotifications] = useState(false);
  const [notifications, setNotifications] = useState<NotificationItem[]>([]);
  const [recentScans, setRecentScans] = useState<NotificationScanItem[]>([]);
  const [openVulnCount, setOpenVulnCount] = useState<number>(0);
  const [livePingCount, setLivePingCount] = useState<number>(0);
  const [notifError, setNotifError] = useState<string | null>(null);
  const notifRef = useRef<HTMLDivElement>(null);

  const refreshBadgeStats = useCallback((signal?: AbortSignal) => {
    fetch("/api/stats", { signal })
      .then((res) => (res.ok ? res.json().catch(() => null) : null))
      .then((data) => {
        const count =
          typeof data?.activeVulnerabilities === "number"
            ? data.activeVulnerabilities
            : data?.openVulnerabilities;
        if (typeof count === "number") {
          setOpenVulnCount(count);
        }
        if (Array.isArray(data?.recentScans)) {
          setRecentScans(data.recentScans.slice(0, 3));
        }
      })
      .catch((err) => {
        if (err instanceof Error && err.name === "AbortError") return;
      });
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    refreshBadgeStats(controller.signal);

    const unsubscribe = subscribeWorkspaceEvents(() => {
      setLivePingCount((prev) => prev + 1);
      refreshBadgeStats();
    });

    const handleOpenNotifications = () => setShowNotifications(true);
    window.addEventListener("veydris:open-notifications", handleOpenNotifications);

    return () => {
      controller.abort();
      unsubscribe();
      window.removeEventListener("veydris:open-notifications", handleOpenNotifications);
    };
  }, [refreshBadgeStats]);

  useEffect(() => {
    if (!showNotifications) return;
    setLivePingCount(0);
    const controller = new AbortController();
    setNotifError(null);
    const statsController = new AbortController();
    Promise.all([
      fetch("/api/vulnerabilities?status=OPEN&limit=4", { signal: controller.signal }),
      fetch("/api/stats", { signal: statsController.signal }),
    ])
      .then(async ([vulnRes, statsRes]) => {
        if (!vulnRes.ok) throw new Error(`HTTP ${vulnRes.status}`);
        const vulns = await vulnRes.json().catch(() => []);
        if (Array.isArray(vulns)) {
          setNotifications(vulns.slice(0, 4));
        }
        if (statsRes.ok) {
          const st = await statsRes.json().catch(() => null);
          if (typeof st?.activeVulnerabilities === "number") {
            setOpenVulnCount(st.activeVulnerabilities);
          }
          if (Array.isArray(st?.recentScans)) {
            setRecentScans(st.recentScans.slice(0, 3));
          }
        }
      })
      .catch((err) => {
        if (err instanceof Error && err.name === "AbortError") return;
        setNotifError("Unable to load notifications right now.");
      });
    return () => {
      controller.abort();
      statsController.abort();
    };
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
          type="button"
          onClick={toggleMobileMenu}
          className="md:hidden text-slate-400 hover:text-white min-h-[44px] min-w-[44px] flex items-center justify-center rounded-lg hover:bg-navy-800 transition-colors shrink-0"
          title="Toggle Navigation Menu"
          aria-label="Toggle Navigation Menu"
        >
          <Menu className="w-5 h-5" />
        </button>

        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-1.5 min-w-0">
            <h1 className="text-sm sm:text-base font-semibold text-white tracking-tight truncate">{title}</h1>
            {glossaryKey && <InfoTooltip glossaryKey={glossaryKey} />}
          </div>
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
            aria-label="Search CVEs or endpoints"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search CVEs or endpoints... (↵)"
            className="w-56 lg:w-64 h-9 pl-9 pr-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white placeholder-slate-400 focus:outline-none focus:border-brand-500 transition-colors"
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

        {/* Quickstart Guide Trigger */}
        <button
          type="button"
          onClick={() => window.dispatchEvent(new CustomEvent("veydris:open-onboarding"))}
          title="Open Quickstart Onboarding Guide"
          aria-label="Open Quickstart Onboarding Guide"
          className="min-h-[44px] min-w-[44px] sm:w-9 sm:h-9 rounded-lg bg-navy-950 border border-navy-800 flex items-center justify-center text-slate-400 hover:text-brand-300 hover:border-navy-700 transition-colors"
        >
          <HelpCircle className="w-4 h-4" />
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
            {(openVulnCount > 0 || livePingCount > 0) && (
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

              <div className="space-y-2 text-xs max-h-80 overflow-y-auto">
                {notifError && (
                  <div className="p-3 text-center text-red-400 text-xs">{notifError}</div>
                )}
                {!notifError && notifications.length === 0 && recentScans.length === 0 && (
                  <div className="p-3 text-center text-slate-400 text-xs">
                    No active open vulnerabilities or recent scans yet.
                  </div>
                )}
                {!notifError && notifications.length > 0 && (
                  <div className="space-y-1.5">
                    <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                      Open Findings ({openVulnCount})
                    </div>
                    {notifications.map((vuln) => (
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
                )}
                {!notifError && recentScans.length > 0 && (
                  <div className="space-y-1.5 pt-2 border-t border-navy-800">
                    <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                      Live Scan Feed
                    </div>
                    {recentScans.map((scan) => (
                      <Link
                        key={scan.id}
                        href="/dashboard/scans"
                        onClick={() => setShowNotifications(false)}
                        className="block p-2 rounded-lg border border-navy-800 bg-navy-950/70 hover:border-brand-500/40 transition-colors"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="inline-flex items-center gap-1.5 text-[11px] font-medium text-slate-200 truncate">
                            <Radio className="w-3 h-3 text-brand-400 shrink-0" />
                            <span className="truncate">{scan.targetName || scan.targetUrl || "Target"}</span>
                          </span>
                          <span className="text-[10px] font-mono text-slate-400 shrink-0">
                            {scan.status} &bull; {scan.findingsCount} findings
                          </span>
                        </div>
                      </Link>
                    ))}
                  </div>
                )}
              </div>

              <div className="pt-2 border-t border-navy-800 text-center">
                <Link
                  href="/dashboard/vulnerabilities"
                  onClick={() => setShowNotifications(false)}
                  className="text-xs text-brand-400 hover:text-brand-300 font-semibold inline-flex items-center justify-center min-h-[44px] sm:min-h-[32px] px-2 gap-1"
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
