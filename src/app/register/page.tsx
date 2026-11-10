"use client";

import React, { useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { Lock, Mail, ArrowRight, User } from "lucide-react";
import { Button } from "@/components/ui/Button";

export default function RegisterPage() {
  const router = useRouter();
  const [name, setName] = useState("SecOps Engineer");
  const [email, setEmail] = useState("engineer@veydris.local");
  const [password, setPassword] = useState("••••••••••••");
  const [isLoading, setIsLoading] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setIsLoading(true);
    const effectiveEmail = email.trim() || "engineer@veydris.local";
    const effectiveName = name.trim() || "SecOps Engineer";

    try {
      const res = await fetch("/api/auth/session", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: effectiveEmail,
          name: effectiveName,
          role: "AUDITOR",
        }),
      });

      const data = await res.json();
      if (res.ok && data.user) {
        localStorage.setItem("veydris_user", JSON.stringify(data.user));
      }
    } catch (err) {
      console.error("Registration session error", err);
    } finally {
      router.push("/dashboard");
    }
  };

  return (
    <div className="min-h-screen bg-navy-950 flex items-center justify-center p-4 sm:p-6 lg:p-8">
      <div className="w-full max-w-4xl grid grid-cols-1 lg:grid-cols-2 rounded-2xl bg-navy-900 border border-navy-800 shadow-2xl overflow-hidden">
        {/* Left Branded Art Banner */}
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
                Create Free Security Workspace
              </h2>
              <p className="text-xs sm:text-sm text-slate-400 leading-relaxed">
                Zero credit card required. Instantly deploy automated vulnerability monitoring and continuous DAST testing for all your web services.
              </p>
            </div>
          </div>

          <div className="my-8 flex items-center justify-center">
            <div className="relative w-32 h-32 flex items-center justify-center">
              <div className="absolute inset-0 bg-brand-500/20 blur-2xl rounded-full" />
              <div className="relative text-7xl font-black text-transparent bg-clip-text bg-gradient-to-b from-brand-400 via-brand-600 to-indigo-600 select-none drop-shadow-[0_10px_25px_rgba(37,99,235,0.4)]">
                V
              </div>
            </div>
          </div>

          <div className="text-[11px] text-slate-500 flex items-center justify-between">
            <span>Community Open Source</span>
            <span>Zero Subscription Forever</span>
          </div>
        </div>

        {/* Right Registration Form */}
        <div className="p-8 sm:p-10 flex flex-col justify-center space-y-6">
          <div className="space-y-1">
            <h3 className="text-xl font-bold text-white">Get Started with Veydris</h3>
            <p className="text-xs text-slate-400">Initialize your local security scanning environment.</p>
          </div>

          <form onSubmit={handleSubmit} className="space-y-4">
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">Full Name</label>
              <div className="relative">
                <User className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  required
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="SecOps Engineer"
                  className="w-full h-10 pl-9 pr-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-brand-500 transition-colors"
                />
              </div>
            </div>

            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">Work Email</label>
              <div className="relative">
                <Mail className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="engineer@veydris.local"
                  className="w-full h-10 pl-9 pr-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-brand-500 transition-colors"
                />
              </div>
            </div>

            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">Set Password</label>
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

            <Button type="submit" variant="primary" className="w-full" isLoading={isLoading}>
              Initialize Console
              <ArrowRight className="w-4 h-4 ml-2" />
            </Button>
          </form>

          <p className="text-center text-xs text-slate-400 pt-2">
            Already have a workspace?{" "}
            <Link href="/login" className="text-brand-400 hover:text-brand-300 font-medium">
              Sign in to console
            </Link>
          </p>
        </div>
      </div>
    </div>
  );
}
