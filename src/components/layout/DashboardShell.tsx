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
        {/* Desktop & Mobile Responsive Sidebar */}
        <Sidebar
          mobileOpen={isMobileOpen}
          onCloseMobile={() => setIsMobileOpen(false)}
        />

        {/* Main Content Area */}
        <div className="flex-1 md:pl-64 flex flex-col min-w-0">
          <main className="flex-1 min-w-0">{children}</main>
        </div>
        <CommandPalette />
        <OnboardingModal />
      </div>
    </MobileNavContext.Provider>
  );
}
