"use client";

import React, { useState, useEffect, useRef } from "react";
import Link from "next/link";
import { ArrowRight, Menu, X } from "lucide-react";
import { getButtonClassName } from "@/components/ui/Button";
import { BrandLogo } from "@/components/ui/BrandLogo";

const NAV_LINKS = [
  { href: "/#how-it-works", label: "Check this site" },
  { href: "/#features", label: "Engineering tools" },
  { href: "/#engine", label: "Simulation API" },
  { href: "/docs/self-hosting", label: "Self-host" },
  { href: "/docs", label: "Docs" },
] as const;

export function Navbar() {
  const [isMobileMenuOpen, setIsMobileMenuOpen] = useState(false);

  const menuButtonRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (!isMobileMenuOpen) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setIsMobileMenuOpen(false);
        menuButtonRef.current?.focus();
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [isMobileMenuOpen]);

  useEffect(() => {
    const query = window.matchMedia("(min-width: 1024px)");
    const closeOnDesktop = () => { if (query.matches) setIsMobileMenuOpen(false); };
    query.addEventListener("change", closeOnDesktop);
    return () => query.removeEventListener("change", closeOnDesktop);
  }, []);

  return (
    <nav aria-label="Primary site navigation" className="relative z-40 border-b border-stone-300 bg-editorial-paper text-editorial-ink">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        <div className="flex items-center justify-between h-16">
          {/* Brand Logo */}
          <Link href="/" className="inline-flex min-h-11 items-center">
            <BrandLogo light size="md" />
          </Link>

          {/* Desktop Nav Links */}
          <div className="hidden lg:flex items-center gap-6 text-sm font-medium text-editorial-muted">
            {NAV_LINKS.map((item) => (
              <Link key={item.href} href={item.href} className="inline-flex min-h-11 items-center hover:text-editorial-cobalt">
                {item.label}
              </Link>
            ))}
          </div>

          {/* Desktop CTA Actions & Mobile Toggle */}
          <div className="flex items-center gap-2 sm:gap-3">
            <Link href="/login" className={getButtonClassName({ variant: "ghost", size: "md", className: "hidden lg:inline-flex min-h-11 text-editorial-cobalt" })}>
              Sign in
            </Link>
            <Link href="/dashboard" prefetch={false} className={getButtonClassName({ variant: "primary", size: "md", className: "hidden lg:inline-flex bg-editorial-cobalt hover:bg-blue-800" })}>
              Workspace
              <ArrowRight className="w-3.5 h-3.5 ml-1.5" aria-hidden="true" />
            </Link>

            {/* Mobile Menu Hamburger Button */}
            <button
              type="button"
              ref={menuButtonRef}
              onClick={() => setIsMobileMenuOpen(!isMobileMenuOpen)}
              className="lg:hidden w-11 h-11 flex items-center justify-center rounded-lg text-editorial-ink hover:bg-white focus:outline-none focus:ring-2 focus:ring-brand-500/40 transition-colors"
              aria-label="Toggle navigation menu"
              aria-expanded={isMobileMenuOpen}
              aria-controls="mobile-site-navigation"
            >
              {isMobileMenuOpen ? <X className="w-6 h-6" /> : <Menu className="w-6 h-6" />}
            </button>
          </div>
        </div>
      </div>

      {/* Mobile Slide-down Drawer */}
      <div id="mobile-site-navigation" hidden={!isMobileMenuOpen}>
        <div className="lg:hidden bg-editorial-paper border-b border-stone-300 px-4 pt-3 pb-6 space-y-4">
          <div className="flex flex-col space-y-1">
            {NAV_LINKS.map((item) => (
              <Link
                key={item.href}
                href={item.href}
                onClick={() => setIsMobileMenuOpen(false)}
                className="min-h-[44px] flex items-center px-3 py-2.5 rounded-lg text-sm font-medium text-editorial-ink hover:bg-white transition-colors"
              >
                {item.label}
              </Link>
            ))}
          </div>

          <div className="pt-3 border-t border-stone-300 flex flex-col gap-2.5">
            <Link
              href="/login"
              onClick={() => setIsMobileMenuOpen(false)}
              className={getButtonClassName({ variant: "ghost", size: "md", className: "w-full justify-center text-editorial-cobalt" })}
            >
              Sign in
            </Link>
            <Link
              href="/dashboard"
              prefetch={false}
              onClick={() => setIsMobileMenuOpen(false)}
              className={getButtonClassName({ variant: "primary", size: "md", className: "w-full justify-center bg-editorial-cobalt hover:bg-blue-800" })}
            >
              Workspace
              <ArrowRight className="w-4 h-4 ml-2" />
            </Link>
          </div>
        </div>
      </div>
    </nav>
  );
}
