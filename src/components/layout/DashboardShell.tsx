"use client";

import React, { useState } from "react";
import { Sidebar } from "./Sidebar";
import { CommandPalette } from "./CommandPalette";
import { OnboardingModal } from "@/components/dashboard/OnboardingModal";

interface DashboardShellProps {
  children: React.ReactNode;
}

export const MobileNavContext = React.createContext<{
  isMobileOpen: boolean;
  setIsMobileOpen: (open: boolean) => void;
  toggleMobileMenu: () => void;
}>({
  isMobileOpen: false,
  setIsMobileOpen: () => {},
  toggleMobileMenu: () => {},
});

export function DashboardShell({ children }: DashboardShellProps) {
  const [isMobileOpen, setIsMobileOpen] = useState(false);

  const toggleMobileMenu = () => setIsMobileOpen((prev) => !prev);

  return (
    <MobileNavContext.Provider value={{ isMobileOpen, setIsMobileOpen, toggleMobileMenu }}>
      <div className="min-h-screen bg-navy-950 text-slate-100 flex">
        <a
          href="#main-content"
          className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-[60] focus:px-4 focus:py-2 focus:rounded-lg focus:bg-brand-600 focus:text-white focus:text-xs focus:font-semibold"
        >
          Skip to main content
        </a>
        {/* Desktop & Mobile Responsive Sidebar */}
        <Sidebar
          mobileOpen={isMobileOpen}
          onCloseMobile={() => setIsMobileOpen(false)}
        />

        {/* Main Content Area */}
        <div className="flex-1 md:pl-64 flex flex-col min-w-0">
          <main id="main-content" tabIndex={-1} className="flex-1 min-w-0 focus:outline-none">
            {children}
          </main>
        </div>
        <CommandPalette />
        <OnboardingModal />
      </div>
    </MobileNavContext.Provider>
  );
}
