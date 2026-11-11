"use client";

import React, { useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { Shield, Lock, Mail, ArrowRight, KeyRound, AlertCircle } from "lucide-react";
import { Button } from "@/components/ui/Button";

export default function LoginPage() {
  const router = useRouter();
  const [email, setEmail] = useState("admin@veydris.local");
  const [password, setPassword] = useState("admin123");
  const [totpCode, setTotpCode] = useState("");
  const [requires2fa, setRequires2fa] = useState(false);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setIsLoading(true);
    setError(null);

    const effectiveEmail = email.trim() || "admin@veydris.local";
    const effectiveName = effectiveEmail.split("@")[0].toUpperCase() || "SecOps Admin";

    try {
      const res = await fetch("/api/auth/session", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: effectiveEmail,
          password,
          name: effectiveName,
          role: "ADMIN",
          totpCode: requires2fa ? totpCode.trim() : undefined,
        }),
      });

      const data = await res.json();

      if (res.ok) {
        if (data.requires2fa) {
          setRequires2fa(true);
          setIsLoading(false);
          return;
        }

        if (data.user) {
          localStorage.setItem("veydris_user", JSON.stringify(data.user));
          const fromParam = typeof window !== "undefined" ? new URLSearchParams(window.location.search).get("from") : null;
          const dest = fromParam && fromParam.startsWith("/") && !fromParam.startsWith("//") ? fromParam : "/dashboard";
          router.push(dest);
          return;
        }
      } else {
        setError(data.error || "Authentication failed. Please verify credentials.");
      }
    } catch (err: any) {
      setError(err.message || "Failed to connect to authentication gateway.");
    } finally {
      setIsLoading(false);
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
                Continuous Web Security &amp; Vulnerability Triage
              </h2>
              <p className="text-xs sm:text-sm text-slate-400 leading-relaxed">
                Autonomous perimeter reconnaissance, AST-based SAST, FIRST CVSS v3.1 scoring, and real-time attack surface management.
              </p>
            </div>
          </div>

          <div className="pt-8 text-xs text-slate-500 flex items-center gap-2">
            <Shield className="w-4 h-4 text-brand-400" />
            <span>Zero-Cost Open-Source DevSecOps Engine</span>
          </div>
        </div>

        {/* Right Auth Form */}
        <div className="p-8 sm:p-10 flex flex-col justify-center space-y-6">
          <div>
            <h3 className="text-lg font-bold text-white tracking-tight">
              {requires2fa ? "Two-Factor Verification" : "Sign in to SecOps Console"}
            </h3>
            <p className="text-xs text-slate-400 mt-1">
              {requires2fa
                ? "Enter the 6-digit code from your authenticator app."
                : "Enter your registered credentials to access monitored perimeters."}
            </p>
          </div>

          {error && (
            <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 flex items-center gap-2 text-xs text-rose-400">
              <AlertCircle className="w-4 h-4 flex-shrink-0" />
              <span>{error}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            {!requires2fa ? (
              <>
                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-slate-300">Work Email Address</label>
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
                    <span className="text-[11px] text-slate-500">Default: admin123</span>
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
              </>
            ) : (
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-slate-300">Authenticator 6-Digit Code</label>
                <div className="relative">
                  <KeyRound className="w-4 h-4 text-brand-400 absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    type="text"
                    required
                    maxLength={6}
                    autoFocus
                    value={totpCode}
                    onChange={(e) => setTotpCode(e.target.value)}
                    placeholder="123456"
                    className="w-full h-10 pl-9 pr-3 rounded-lg bg-navy-950 border border-brand-500/50 text-sm font-mono tracking-widest text-white placeholder-slate-500 focus:outline-none focus:border-brand-500 transition-colors"
                  />
                </div>
              </div>
            )}

            <Button type="submit" variant="primary" className="w-full" isLoading={isLoading}>
              {requires2fa ? "Verify & Enter Console" : "Sign In to Dashboard"}
              <ArrowRight className="w-4 h-4 ml-2" />
            </Button>
          </form>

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
