"use client";

import React, { useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { Shield, Lock, Mail, ArrowRight, Code } from "lucide-react";
import { Button } from "@/components/ui/Button";

export default function LoginPage() {
  const router = useRouter();
  const [email, setEmail] = useState("admin@veydris.local");
  const [password, setPassword] = useState("••••••••••••");
  const [isLoading, setIsLoading] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setIsLoading(true);
    const effectiveEmail = email.trim() || "admin@veydris.local";
    const effectiveName = effectiveEmail.split("@")[0].toUpperCase() || "SecOps Admin";

    try {
      const res = await fetch("/api/auth/session", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: effectiveEmail,
          name: effectiveName,
          role: "ADMIN",
        }),
      });

      const data = await res.json();
      if (res.ok && data.user) {
        localStorage.setItem("veydris_user", JSON.stringify(data.user));
      }
    } catch (err) {
      console.error("Session authentication error", err);
    } finally {
      router.push("/dashboard");
    }
  };

  return (
    <div className="min-h-screen bg-navy-950 flex items-center justify-center p-4 sm:p-6 lg:p-8">
      <div className="w-full max-w-4xl grid grid-cols-1 lg:grid-cols-2 rounded-2xl bg-navy-900 border border-navy-800 shadow-2xl overflow-hidden">
        {/* Left Branded Art Banner (Figma Auth Screen) */}
        <div className="relative bg-gradient-to-br from-navy-950 via-navy-900 to-navy-850 p-8 sm:p-10 flex flex-col justify-between border-b lg:border-b-0 lg:border-r border-navy-800">
          <div className="space-y-4">
            <Link href="/" className="inline-flex items-center gap-2.5">
              <div className="w-8 h-8 rounded-lg bg-brand-600 flex items-center justify-center text-white font-extrabold text-lg shadow-md shadow-brand-500/30">
                V
              </div>
              <span className="text-xl font-bold text-white tracking-tight">Veydris</span>
            </Link>

            <div className="pt-8 space-y-3">
              <h2 className="text-2xl sm:text-3xl font-extrabold text-white leading-tight">
                Continuous Web Security & Vulnerability Triage
              </h2>
              <p className="text-xs sm:text-sm text-slate-400 leading-relaxed">
                Empowering engineering teams with automated attack surface discovery, DAST vulnerability validation, and verifiable HTTP proof of concept.
              </p>
            </div>
          </div>

          {/* Stylized Giant Glowing "V" Emblem from Figma Design */}
          <div className="my-8 flex items-center justify-center">
            <div className="relative w-32 h-32 flex items-center justify-center">
              <div className="absolute inset-0 bg-brand-500/20 blur-2xl rounded-full" />
              <div className="relative text-7xl font-black text-transparent bg-clip-text bg-gradient-to-b from-brand-400 via-brand-600 to-indigo-600 select-none drop-shadow-[0_10px_25px_rgba(37,99,235,0.4)]">
                V
              </div>
            </div>
          </div>

          <div className="text-[11px] text-slate-500 flex items-center justify-between">
            <span>Enterprise SecOps Platform</span>
            <span>100% Free & Open Source</span>
          </div>
        </div>

        {/* Right Authentication Form */}
        <div className="p-8 sm:p-10 flex flex-col justify-center space-y-6">
          <div className="space-y-1">
            <h3 className="text-xl font-bold text-white">Sign in to console</h3>
            <p className="text-xs text-slate-400">Access your security targets and vulnerability findings.</p>
          </div>

          <form onSubmit={handleSubmit} className="space-y-4">
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">Email Address</label>
              <div className="relative">
                <Mail className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="admin@veydris.local"
                  className="w-full h-10 pl-9 pr-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-brand-500 transition-colors"
                />
              </div>
            </div>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <label className="text-xs font-medium text-slate-300">Master Password</label>
                <a href="#" className="text-[11px] text-brand-400 hover:text-brand-300">
                  Forgot password?
                </a>
              </div>
              <div className="relative">
                <Lock className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type="password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="••••••••••••"
                  className="w-full h-10 pl-9 pr-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-brand-500 transition-colors"
                />
              </div>
            </div>

            <div className="flex items-center justify-between text-xs text-slate-400">
              <label className="flex items-center gap-2 cursor-pointer">
                <input type="checkbox" defaultChecked className="rounded bg-navy-950 border-navy-800 text-brand-600 focus:ring-0" />
                <span>Remember console session</span>
              </label>
            </div>

            <Button type="submit" variant="primary" className="w-full" isLoading={isLoading}>
              Sign In to Dashboard
              <ArrowRight className="w-4 h-4 ml-2" />
            </Button>
          </form>

          <div className="relative flex items-center justify-center">
            <div className="border-t border-navy-800 w-full" />
            <span className="bg-navy-900 px-3 text-[11px] text-slate-500 uppercase tracking-wider relative">
              or continue with
            </span>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <button
              onClick={() => router.push("/dashboard")}
              className="h-9 rounded-lg bg-navy-950 border border-navy-800 hover:bg-navy-850 text-xs text-slate-300 flex items-center justify-center gap-2 transition-colors"
            >
              <svg className="w-4 h-4 fill-current" viewBox="0 0 24 24">
                <path fillRule="evenodd" clipRule="evenodd" d="M12 2C6.477 2 2 6.484 2 12.017c0 4.425 2.865 8.18 6.839 9.504.5.092.682-.217.682-.483 0-.237-.008-.868-.013-1.703-2.782.605-3.369-1.343-3.369-1.343-.454-1.158-1.11-1.466-1.11-1.466-.908-.62.069-.608.069-.608 1.003.07 1.53 1.032 1.53 1.032.892 1.53 2.341 1.088 2.91.832.092-.647.35-1.088.636-1.338-2.22-.253-4.555-1.113-4.555-4.951 0-1.093.39-1.988 1.029-2.688-.103-.253-.446-1.272.098-2.65 0 0 .84-.27 2.75 1.026A9.564 9.564 0 0112 6.844c.85.004 1.705.115 2.504.337 1.909-1.296 2.747-1.027 2.747-1.027.546 1.379.202 2.398.1 2.651.64.7 1.028 1.595 1.028 2.688 0 3.848-2.339 4.695-4.566 4.943.359.309.678.92.678 1.855 0 1.338-.012 2.419-.012 2.747 0 .268.18.58.688.482A10.019 10.019 0 0022 12.017C22 6.484 17.522 2 12 2z" />
              </svg>
              <span>GitHub</span>
            </button>
            <button
              onClick={() => router.push("/dashboard")}
              className="h-9 rounded-lg bg-navy-950 border border-navy-800 hover:bg-navy-850 text-xs text-slate-300 flex items-center justify-center gap-2 transition-colors"
            >
              <Shield className="w-4 h-4 text-brand-400" />
              <span>Local Dev SSO</span>
            </button>
          </div>

          <p className="text-center text-xs text-slate-400 pt-2">
            Don&apos;t have an account?{" "}
            <Link href="/register" className="text-brand-400 hover:text-brand-300 font-medium">
              Create free workspace
            </Link>
          </p>
        </div>
      </div>
    </div>
  );
}
