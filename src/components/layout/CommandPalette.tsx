"use client";

import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useDialogLifecycle } from "@/hooks/useDialogLifecycle";
import { useRouter } from "next/navigation";
import {
  Search,
  ShieldAlert,
  Terminal,
  Award,
  CornerDownLeft,
  X,
  Compass,
  Bell,
  LogOut,
  Activity,
  ExternalLink,
  ShieldCheck,
} from "lucide-react";
import { DASHBOARD_NAV_ITEMS } from "@/config/navigation";

interface CommandItem {
  id: string;
  label: string;
  category: string;
  href?: string;
  external?: boolean;
  action?: () => void | boolean | Promise<void>;
  keywords: string;
  icon: React.ComponentType<{ className?: string }>;
}

const COMMAND_ITEMS: CommandItem[] = [
  ...DASHBOARD_NAV_ITEMS.map((item) => ({
    id: item.id,
    label: item.commandLabel,
    category: "Navigation",
    href: item.href,
    keywords: item.keywords,
    icon: item.icon,
  })),
  {
    id: "act-onboarding",
    label: "Open Quickstart Guide (4-Step Walkthrough)",
    category: "Quick Actions",
    action: () => window.dispatchEvent(new CustomEvent("veydris:open-onboarding")),
    keywords: "help start guide tutorial onboarding",
    icon: Compass,
  },
  {
    id: "act-notifications",
    label: "Open workspace notifications",
    category: "Quick Actions",
    action: () => window.dispatchEvent(new CustomEvent("veydris:open-notifications")),
    keywords: "alerts bell live events scans",
    icon: Bell,
  },
  {
    id: "triage-crit",
    label: "Filter Critical Vulnerabilities",
    category: "Quick Triage",
    href: "/dashboard/vulnerabilities?severity=CRITICAL",
    keywords: "critical finding review",
    icon: ShieldAlert,
  },
  {
    id: "triage-high",
    label: "Filter High Severity Findings",
    category: "Quick Triage",
    href: "/dashboard/vulnerabilities?severity=HIGH",
    keywords: "high risk patch",
    icon: ShieldAlert,
  },
  {
    id: "ext-openapi",
    label: "OpenAPI 3.1 JSON Spec",
    category: "Endpoints",
    href: "/api/docs",
    external: true,
    keywords: "swagger schema openapi",
    icon: Terminal,
  },
  {
    id: "ext-health",
    label: "System health endpoint",
    category: "Endpoints",
    href: "/api/health",
    external: true,
    keywords: "status database latency engines",
    icon: Activity,
  },
  {
    id: "ext-badge",
    label: "Recorded Posture SVG Badge",
    category: "Endpoints",
    href: "/api/badge",
    external: true,
    keywords: "readme github shields svg",
    icon: Award,
  },
  {
    id: "ext-security-txt",
    label: "RFC 9116 security.txt",
    category: "Endpoints",
    href: "/.well-known/security.txt",
    external: true,
    keywords: "disclosure vulnerability contact pgp",
    icon: ShieldCheck,
  },
  {
    id: "nav-landing",
    label: "Public Product Landing Page",
    category: "Account",
    href: "/",
    keywords: "home overview marketing docs",
    icon: ExternalLink,
  },
  {
    id: "act-logout",
    label: "Sign Out of Console",
    category: "Account",
    action: async () => {
      try {
        const res = await fetch("/api/auth/session", { method: "DELETE" });
        if (!res.ok) return;
        try {
          localStorage.removeItem("veydris_user");
        } catch {
          // The server has ended the session; optional storage must not block navigation.
        }
        window.location.assign("/login");
      } catch {
        // Network error — keep user on page rather than assuming sign out succeeded
      }
    },
    keywords: "logout exit switch account session",
    icon: LogOut,
  },
];

export function CommandPalette() {
  const router = useRouter();
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return COMMAND_ITEMS;
    return COMMAND_ITEMS.filter(
      (item) =>
        item.label.toLowerCase().includes(q) ||
        item.category.toLowerCase().includes(q) ||
        item.keywords.toLowerCase().includes(q)
    );
  }, [query]);

  useEffect(() => {
    setActiveIndex(0);
  }, [query]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setOpen((prev) => !prev);
      }
    };
    const onOpenEvent = () => setOpen(true);

    window.addEventListener("keydown", onKeyDown);
    window.addEventListener("veydris:open-command-palette", onOpenEvent);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      window.removeEventListener("veydris:open-command-palette", onOpenEvent);
    };
  }, []);

  const dialogRef = useRef<HTMLDivElement>(null);
  const closePalette = useCallback(() => setOpen(false), []);
  useDialogLifecycle(open, closePalette, dialogRef);

  useEffect(() => {
    if (!open) return;
    setQuery("");
    setActiveIndex(0);
    const timer = setTimeout(() => inputRef.current?.focus(), 10);
    return () => clearTimeout(timer);
  }, [open]);

  useEffect(() => {
    if (!open || filtered.length === 0) return;
    const item = filtered[activeIndex];
    if (!item) return;
    document.getElementById(`cmd-option-${item.id}`)?.scrollIntoView({ block: "nearest" });
  }, [open, activeIndex, filtered]);

  const executeItem = (item: CommandItem) => {
    setOpen(false);
    if (item.action) {
      void item.action();
      return;
    }
    if (item.href) {
      if (item.external) {
        window.open(item.href, "_blank", "noopener,noreferrer");
      } else {
        router.push(item.href);
      }
    }
  };

  const handleInputKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (filtered.length === 0) return;
    if (e.key === "ArrowDown") {
      e.preventDefault();
      setActiveIndex((prev) => (prev + 1) % filtered.length);
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setActiveIndex((prev) => (prev - 1 + filtered.length) % filtered.length);
    } else if (e.key === "Enter") {
      e.preventDefault();
      const item = filtered[activeIndex];
      if (item) {
        executeItem(item);
      }
    }
  };

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center pt-16 sm:pt-24 px-4 bg-slate-950/75 backdrop-blur-sm"
      onClick={() => setOpen(false)}
    >
      <div
        ref={dialogRef}
        tabIndex={-1}
        role="dialog"
        aria-modal="true"
        aria-label="Quick Command Palette"
        className="w-full max-w-xl bg-navy-900 border border-navy-700 rounded-xl shadow-2xl overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-3 px-4 py-3 border-b border-navy-800">
          <Search className="w-4 h-4 text-slate-400 shrink-0" />
          <input
            ref={inputRef}
            type="text"
            role="combobox"
            aria-autocomplete="list"
            aria-expanded={open}
            aria-controls="command-palette-listbox"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={handleInputKeyDown}
            placeholder="Jump to module, filter findings, or open endpoint..."
            aria-label="Search commands and routes"
            aria-activedescendant={
              filtered[activeIndex] ? `cmd-option-${filtered[activeIndex].id}` : undefined
            }
            className="w-full bg-transparent text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none"
          />
          <button
            type="button"
            onClick={() => setOpen(false)}
            aria-label="Close command palette"
            className="min-h-[44px] min-w-[44px] flex items-center justify-center rounded-lg text-slate-400 hover:text-white hover:bg-navy-800 transition-colors"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <ul id="command-palette-listbox" role="listbox" aria-label="Command results" className="max-h-80 overflow-y-auto p-2 space-y-1">
          {filtered.length === 0 ? (
            <li className="px-4 py-6 text-center text-sm text-slate-400">
              No matching routes or actions found.
            </li>
          ) : (
            filtered.map((item, idx) => {
              const Icon = item.icon;
              const isActive = idx === activeIndex;
              return (
                <li
                  key={item.id}
                  id={`cmd-option-${item.id}`}
                  role="option"
                  aria-selected={isActive}
                >
                  <button
                    type="button"
                    onClick={() => executeItem(item)}
                    onMouseEnter={() => setActiveIndex(idx)}
                    className={`w-full min-h-[44px] px-3 py-2 rounded-lg flex items-center justify-between text-left transition-colors ${
                      isActive
                        ? "bg-blue-600/20 text-blue-300 border border-blue-500/30"
                        : "text-slate-200 hover:bg-navy-800 border border-transparent"
                    }`}
                  >
                    <div className="flex items-center gap-3 min-w-0">
                      <Icon className="w-4 h-4 shrink-0 text-slate-400" />
                      <span className="text-sm font-medium truncate">{item.label}</span>
                    </div>
                    <div className="flex items-center gap-2 shrink-0 ml-2">
                      <span className="text-[11px] font-mono text-slate-400 bg-navy-950 px-2 py-0.5 rounded border border-navy-800">
                        {item.category}
                      </span>
                      {isActive && <CornerDownLeft className="w-3.5 h-3.5 text-blue-400" />}
                    </div>
                  </button>
                </li>
              );
            })
          )}
        </ul>

        <div className="px-4 py-2 bg-navy-950 border-t border-navy-800 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
          <span>Use ↑ ↓ to navigate, Enter to open</span>
          <span className="font-mono">Ctrl+K / Cmd+K</span>
        </div>
      </div>
    </div>
  );
}
