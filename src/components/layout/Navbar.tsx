"use client";

import React, { useState, useEffect, useRef } from "react";
import Link from "next/link";
import { ArrowRight, Menu, X } from "lucide-react";
import { getButtonClassName } from "@/components/ui/Button";
import { BrandLogo } from "@/components/ui/BrandLogo";

const NAV_LINKS = [
  { href: "/#features", label: "Platform Features" },
  { href: "/#engine", label: "Simulation API" },
  { href: "/docs/self-hosting", label: "Self-Hosting" },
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
    <nav aria-label="Primary site navigation" className="fixed top-0 left-0 right-0 z-40 bg-navy-950/80 backdrop-blur-md border-b border-navy-800">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        <div className="flex items-center justify-between h-16">
          {/* Brand Logo */}
          <Link href="/" className="group">
            <BrandLogo badge="SecOps" size="md" />
          </Link>

          {/* Desktop Nav Links */}
          <div className="hidden lg:flex items-center gap-6 text-sm font-medium text-slate-300">
            {NAV_LINKS.map((item) => (
              <Link key={item.href} href={item.href} className="hover:text-white transition-colors">
                {item.label}
              </Link>
            ))}
          </div>

          {/* Desktop CTA Actions & Mobile Toggle */}
          <div className="flex items-center gap-2 sm:gap-3">
            <Link href="/login" className={getButtonClassName({ variant: "ghost", size: "sm", className: "hidden lg:inline-flex" })}>
              Sign In
            </Link>
            <Link href="/dashboard" prefetch={false} className={getButtonClassName({ variant: "primary", size: "sm", className: "hidden lg:inline-flex" })}>
              Launch Console
              <ArrowRight className="w-3.5 h-3.5 ml-1.5" aria-hidden="true" />
            </Link>

            {/* Mobile Menu Hamburger Button */}
            <button
              type="button"
              ref={menuButtonRef}
              onClick={() => setIsMobileMenuOpen(!isMobileMenuOpen)}
              className="lg:hidden w-11 h-11 flex items-center justify-center rounded-lg text-slate-300 hover:text-white hover:bg-navy-800 focus:outline-none focus:ring-2 focus:ring-brand-500/40 transition-colors"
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
        <div className="lg:hidden bg-navy-950 border-b border-navy-800 px-4 pt-3 pb-6 space-y-4 animate-in slide-in-from-top duration-200">
          <div className="flex flex-col space-y-1">
            {NAV_LINKS.map((item) => (
              <Link
                key={item.href}
                href={item.href}
                onClick={() => setIsMobileMenuOpen(false)}
                className="min-h-[44px] flex items-center px-3 py-2.5 rounded-lg text-sm font-medium text-slate-200 hover:text-white hover:bg-navy-900 transition-colors"
              >
                {item.label}
              </Link>
            ))}
          </div>

          <div className="pt-3 border-t border-navy-800 flex flex-col gap-2.5">
            <Link
              href="/login"
              onClick={() => setIsMobileMenuOpen(false)}
              className={getButtonClassName({ variant: "ghost", size: "md", className: "w-full justify-center" })}
            >
              Sign In
            </Link>
            <Link
              href="/dashboard"
              prefetch={false}
              onClick={() => setIsMobileMenuOpen(false)}
              className={getButtonClassName({ variant: "primary", size: "md", className: "w-full justify-center" })}
            >
              Launch Console
              <ArrowRight className="w-4 h-4 ml-2" />
            </Link>
          </div>
        </div>
      </div>
    </nav>
  );
}
