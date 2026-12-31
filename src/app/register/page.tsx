"use client";

import React, { useState, useEffect } from "react";
import Link from "next/link";
import { BrandLogo } from "@/components/ui/BrandLogo";
import { Shield, Lock, Mail, ArrowRight, User, AlertCircle, Sparkles, Building2 } from "lucide-react";
import { Button } from "@/components/ui/Button";

export default function RegisterPage() {
  const [name, setName] = useState("");
  const [workspaceName, setWorkspaceName] = useState("");
  const [reviewReturn, setReviewReturn] = useState(false);
  useEffect(() => {
    setReviewReturn(new URLSearchParams(window.location.search).get("from") === "/dashboard/review");
  }, []);
  const alternate = reviewReturn ? "/login?from=/dashboard/review" : "/login";
  const destination = reviewReturn ? "/dashboard/review" : "/dashboard";
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [isFirstRun, setIsFirstRun] = useState(false);
  const [publicRegEnabled, setPublicRegEnabled] = useState(false);
  const [availability, setAvailability] = useState<"loading" | "ready" | "unavailable">("loading");
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [prefilledEmail, setPrefilledEmail] = useState<string | null>(null);

  useEffect(() => {
    try {
      const savedEmail = localStorage.getItem("veydris_last_email")?.trim();
      const savedName = localStorage.getItem("veydris_last_name")?.trim();
      if (savedEmail) {
        setEmail((prev) => prev || savedEmail);
        setPrefilledEmail(savedEmail);
      }
      if (savedName) {
        setName((prev) => prev || savedName);
      }
    } catch {
      // Ignore storage access errors
    }

    const controller = new AbortController();
    const { signal } = controller;
    fetch("/api/auth/session?bootstrap=1", { signal })
      .then((res) => !signal.aborted && res.ok ? res.json() : null)
      .then((data) => {
        if (signal.aborted) return;
        if (data?.setupRequired !== true && typeof data?.publicRegistrationEnabled !== "boolean") {
          setAvailability("unavailable");
          return;
        }
        setIsFirstRun(data.setupRequired === true);
        setPublicRegEnabled(data.publicRegistrationEnabled === true);
        setAvailability("ready");
      })
      .catch(() => {
        if (!signal.aborted) setAvailability("unavailable");
      });
    return () => controller.abort();
  }, []);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (availability !== "ready" || (!isFirstRun && !publicRegEnabled)) return;
    setIsLoading(true);
    setError(null);

    const effectiveEmail = email.trim();
    const effectiveName = name.trim();

    if (!effectiveName) {
      setError("Please enter your name.");
      setIsLoading(false);
      return;
    }

    if (!effectiveEmail || !effectiveEmail.includes("@")) {
      setError("Please enter a valid work email address.");
      setIsLoading(false);
      return;
    }

    if (!password || password.length < 8) {
      setError("Password must be at least 8 characters long.");
      setIsLoading(false);
      return;
    }

    try {
      const res = await fetch("/api/auth/session", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "register",
          email: effectiveEmail,
          password,
          name: effectiveName,
          workspaceName: workspaceName.trim() || undefined,
        }),
      });

      const data = await res.json().catch(() => null);
      if (res.ok && data?.user) {
        try {
          localStorage.setItem("veydris_user", JSON.stringify(data.user));
          localStorage.setItem("veydris_last_email", effectiveEmail);
          localStorage.setItem("veydris_last_name", effectiveName);
        } catch {
          // The account and cookie session already exist; caching is optional.
        }
        // Full document navigation avoids stale pre-auth Router Cache redirects to /login
        window.location.assign(destination);
        return;
      } else {
        setError(data?.error || "Registration failed. Please try a different email.");
      }
    } catch (err: unknown) {
      setError(err instanceof Error && err.message ? err.message : "Failed to connect to registration service.");
    } finally {
      setIsLoading(false);
    }
  };

  let registrationSubtitle =
    "Public registration is closed in production. Ask a workspace Admin for an invite link from Settings -> Team & RBAC.";
  if (availability !== "ready") {
    registrationSubtitle = "Workspace registration depends on this deployment’s settings.";
  } else if (isFirstRun) {
    registrationSubtitle =
      "Set up the first workspace and its administrator account.";
  } else if (publicRegEnabled) {
    registrationSubtitle =
      "Create a workspace to review code, inspect dependencies and invite teammates.";
  }

  return (
    <main className="min-h-screen bg-navy-950 flex items-center justify-center p-4 sm:p-6 lg:p-8">
      <div className="w-full max-w-4xl grid grid-cols-1 lg:grid-cols-2 rounded-2xl bg-navy-900 border border-navy-800 shadow-2xl overflow-hidden">
        {/* Left Branded Art Banner */}
        <div className="relative bg-gradient-to-br from-navy-950 via-navy-900 to-navy-850 p-8 sm:p-10 flex flex-col justify-between border-b lg:border-b-0 lg:border-r border-navy-800">
          <div className="space-y-4">
            <Link href="/" className="inline-block">
              <BrandLogo size="sm" />
            </Link>

            <div className="pt-8 space-y-3">
              <h1 className="text-2xl sm:text-3xl font-extrabold text-white leading-tight">
                Create Free Security Workspace
              </h1>
              <p className="text-xs sm:text-sm text-slate-400 leading-relaxed">
                Keep your app inventory, findings and review history together.
              </p>
            </div>
          </div>

          <div className="pt-8 text-xs text-slate-500 flex items-center gap-2">
            <Shield className="w-4 h-4 text-brand-400" />
            <span>Open-source workspace</span>
          </div>
        </div>

        {/* Right Register Form */}
        <div className="p-8 sm:p-10 flex flex-col justify-center space-y-6">
          <div>
            <div className="flex items-center gap-2">
              <h2 className="text-lg font-bold text-white tracking-tight">
                {isFirstRun ? "First-Run Super-Admin Setup" : "Create Workspace Account"}
              </h2>
              {isFirstRun && (
                <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-amber-500/10 text-amber-300 border border-amber-500/30 flex items-center gap-1">
                  <Sparkles className="w-3 h-3" /> Initial Owner
                </span>
              )}
            </div>
            <p className="text-xs text-slate-400 mt-1">
              {registrationSubtitle}
            </p>
          </div>

          {availability === "loading" && <p role="status" className="text-sm text-slate-300">Checking registration availability…</p>}
          {availability === "unavailable" && <p role="alert" className="text-sm text-rose-300">Registration status is unavailable. Reload the page to try again.</p>}
          {availability === "ready" && (!isFirstRun && !publicRegEnabled ? (
            <div className="p-4 rounded-xl bg-amber-500/10 border border-amber-500/30 space-y-2 text-xs text-slate-300">
              <div className="font-semibold text-amber-300">Invite-Only Workspace Perimeter</div>
              <p className="leading-relaxed">
                This deployment already has an administrator and public registration is disabled (<code className="text-white font-mono">ALLOW_PUBLIC_REGISTRATION=false</code>).
              </p>
              <p className="leading-relaxed">
                To join an existing workspace, request a 24-hour onboarding link from your Administrator. To allow public users to create their own isolated Security Workspace as Owner (<code className="text-white font-mono">ADMIN</code>), set <code className="text-white font-mono">ALLOW_PUBLIC_REGISTRATION=true</code> in your deployment environment variables.
              </p>
              <Link
                href={alternate}
                className="inline-flex items-center gap-1 font-semibold text-brand-400 hover:text-brand-300 pt-1"
              >
                Go to Sign In &rarr;
              </Link>
            </div>
          ) : (
            <>

          {error && (
            <div
              role="alert"
              className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 flex items-center gap-2 text-xs text-rose-400"
            >
              <AlertCircle className="w-4 h-4 flex-shrink-0" />
              <span>{error}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            <div className="space-y-1.5">
              <label htmlFor="register-name" className="text-xs font-medium text-slate-300">
                Your Full Name
              </label>
              <div className="relative">
                <User className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  id="register-name"
                  name="name"
                  type="text"
                  autoComplete="name"
                  required
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="Alex Rivera"
                  className="w-full h-10 pl-9 pr-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-brand-500 transition-colors"
                />
              </div>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="register-workspace" className="text-xs font-medium text-slate-300">
                Workspace or Company Name <span className="text-slate-500 font-normal">(Optional)</span>
              </label>
              <div className="relative">
                <Building2 className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  id="register-workspace"
                  name="organization"
                  type="text"
                  autoComplete="organization"
                  value={workspaceName}
                  onChange={(e) => setWorkspaceName(e.target.value)}
                  placeholder="Acme Security or My Side Project"
                  className="w-full h-10 pl-9 pr-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-brand-500 transition-colors"
                />
              </div>
            </div>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <label htmlFor="register-email" className="text-xs font-medium text-slate-300">
                  Work Email Address
                </label>
                {prefilledEmail && email === prefilledEmail && (
                  <button
                    type="button"
                    onClick={() => {
                      setEmail("");
                      setName("");
                      setPrefilledEmail(null);
                      try {
                        localStorage.removeItem("veydris_last_email");
                        localStorage.removeItem("veydris_last_name");
                      } catch {
                        // Ignore
                      }
                    }}
                    className="text-[11px] text-slate-400 hover:text-white transition-colors"
                  >
                    Use new email
                  </button>
                )}
              </div>
              <div className="relative">
                <Mail className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  id="register-email"
                  name="email"
                  type="email"
                  autoComplete="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="admin@yourcompany.com"
                  className="w-full h-10 pl-9 pr-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-brand-500 transition-colors"
                />
              </div>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="register-password" className="text-xs font-medium text-slate-300">
                Choose Master Password
              </label>
              <div className="relative">
                <Lock className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  id="register-password"
                  name="password"
                  type="password"
                  autoComplete="new-password"
                  required
                  minLength={8}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Minimum 8 characters"
                  className="w-full h-10 pl-9 pr-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-brand-500 transition-colors"
                />
              </div>
              {prefilledEmail && (
                <p className="text-[11px] text-slate-400">
                  Last email prefilled safely after sign-out. Browser autofill handles saved credentials securely; plaintext passwords are never saved in browser storage.
                </p>
              )}
            </div>

            <div className="p-2.5 rounded-lg bg-navy-950 border border-navy-800 text-[11px] text-slate-400 leading-relaxed">
              <strong className="text-slate-200">Authorized Use Policy:</strong> By creating a workspace, you attest that you will scan only targets, APIs, and code repositories you own or have explicit authorization to test.
            </div>

            <Button type="submit" variant="primary" className="w-full" isLoading={isLoading}>
              {isFirstRun ? "Launch First Security Workspace" : "Create Free Workspace"}
              <ArrowRight className="w-4 h-4 ml-2" />
            </Button>
          </form>

          <p className="text-center text-xs text-slate-400 pt-2">
            Already have an account?{" "}
            <Link href={alternate} className="text-brand-400 hover:text-brand-300 font-medium">
              Sign in to console
            </Link>
          </p>
            </>
          ))}
        </div>
      </div>
    </main>
  );
}
