"use client";

import { SITE_CHECK_PATH } from "@/config/site-check.mjs";
import React, { useState, useEffect, useRef } from "react";
import Link from "next/link";
import { Shield, Lock, Mail, KeyRound, AlertCircle, Sparkles } from "lucide-react";
import { AuthHomeLink, AuthSubmitButton, authInputClassName } from "@/components/auth/AuthControls";

function resolveSafeRedirectDestination(): string {
  const fromParam =
    typeof window !== "undefined" ? new URLSearchParams(window.location.search).get("from") : null;
  if (!fromParam || !fromParam.startsWith("/") || /^\/[\\/]/.test(fromParam)) {
    return "/dashboard";
  }
  try {
    const resolved = new URL(fromParam, window.location.origin);
    if (resolved.origin === window.location.origin) {
      return `${resolved.pathname}${resolved.search}${resolved.hash}`;
    }
  } catch {
    // Fallback cleanly to /dashboard
  }
  return "/dashboard";
}

function persistSignedInUser(user: Record<string, unknown>, effectiveEmail: string): void {
  try {
    localStorage.setItem("veydris_user", JSON.stringify(user));
    localStorage.setItem("veydris_last_email", effectiveEmail);
    if (typeof user.name === "string" && user.name.trim()) {
      localStorage.setItem("veydris_last_name", user.name.trim());
    }
  } catch {
    // A successful cookie-based sign-in must not depend on optional browser storage.
  }
}

export default function LoginPage() {
  const [returnPath, setReturnPath] = useState<string>();
  useEffect(() => {
    const requested = new URLSearchParams(window.location.search).get("from");
    if (requested === "/dashboard/review" || requested === SITE_CHECK_PATH) setReturnPath(requested);
  }, []);
  const alternate = returnPath ? `/register?from=${returnPath}` : "/register";
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [requires2fa, setRequires2fa] = useState(false);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [setupRequired, setSetupRequired] = useState(false);
  const [publicRegEnabled, setPublicRegEnabled] = useState(true);
  const [rememberedEmail, setRememberedEmail] = useState<string | null>(null);
  const pendingSignIn = useRef<AbortController | null>(null);
  const emailInputRef = useRef<HTMLInputElement | null>(null);

  const returnToEmail = useRef(false);

  useEffect(() => {
    if (!requires2fa && returnToEmail.current) {
      emailInputRef.current?.focus();
      returnToEmail.current = false;
    }
  }, [requires2fa]);

  useEffect(() => {
    try {
      const savedEmail = localStorage.getItem("veydris_last_email")?.trim();
      if (savedEmail) {
        setRememberedEmail(savedEmail);
        const inputEl = emailInputRef.current;
        if (!inputEl || (!inputEl.value && document.activeElement !== inputEl)) {
          setEmail((prev) => prev || savedEmail);
        }
      }
    } catch {
      // Ignore storage access errors
    }

    const controller = new AbortController();
    const { signal } = controller;
    fetch("/api/auth/session?bootstrap=1", { signal })
      .then((res) => signal.aborted || !res.ok ? null : res.json())
      .then((data) => {
        if (signal.aborted) return;
        if (data?.setupRequired) {
          setSetupRequired(true);
        }
        if (typeof data?.publicRegistrationEnabled === "boolean") {
          setPublicRegEnabled(data.publicRegistrationEnabled);
        }
      })
      .catch(() => null);
    return () => {
      controller.abort();
      pendingSignIn.current?.abort();
    };
  }, []);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (pendingSignIn.current) return;
    const effectiveEmail = email.trim();
    if (!effectiveEmail) {
      setError("Please enter a valid email address.");
      return;
    }

    const controller = new AbortController();
    pendingSignIn.current = controller;
    const { signal } = controller;
    setIsLoading(true);
    setError(null);
    try {
      const res = await fetch("/api/auth/session", {
        method: "POST",
        signal,
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: effectiveEmail,
          password,
          totpCode: requires2fa ? totpCode.trim() : undefined,
        }),
      });

      if (signal.aborted) return;
      const data = await res.json().catch(() => null);
      if (signal.aborted) return;
      if (!res.ok || !data) {
        setError(data?.error || "Authentication failed. Please verify credentials.");
        return;
      }

      if (data.requires2fa) {
        setRequires2fa(true);
        return;
      }

      if (typeof data.user?.email !== "string" || !data.user.email.trim()) {
        setError("Authentication response did not confirm a session. Please try again.");
        return;
      }
      persistSignedInUser(data.user, effectiveEmail);
      // Full document navigation guarantees middleware & RSC receive the new HttpOnly cookie cleanly
      const dest = resolveSafeRedirectDestination();
      window.location.assign(dest);
    } catch (err: unknown) {
      if (signal.aborted) return;
      setError(err instanceof Error && err.message ? err.message : "Failed to connect to authentication gateway.");
    } finally {
      pendingSignIn.current = null;
      if (!signal.aborted) setIsLoading(false);
    }
  };

  return (
    <main className="min-h-screen bg-navy-950 flex items-center justify-center p-4 sm:p-6 lg:p-8">
      <div className="w-full max-w-4xl grid grid-cols-1 lg:grid-cols-2 rounded-2xl bg-navy-900 border border-navy-800 shadow-2xl overflow-hidden">
        {/* Left Branded Art Banner (Figma Auth Screen) */}
        <div className="relative bg-gradient-to-br from-navy-950 via-navy-900 to-navy-850 p-5 sm:p-10 flex flex-col justify-between border-b lg:border-b-0 lg:border-r border-navy-800">
          <div className="space-y-4">
            <AuthHomeLink />

            <div className="pt-8 space-y-3">
              <h1 className="text-2xl sm:text-3xl font-extrabold text-white leading-tight">
                Review your application security
              </h1>
              <p className="text-xs sm:text-sm text-slate-400 leading-relaxed">
                Review source changes, check dependencies and track findings with your team.
              </p>
            </div>
          </div>

          <div className="pt-8 text-xs text-slate-400 flex items-center gap-2">
            <Shield className="w-4 h-4 text-brand-400" />
            <span>Open-source workspace</span>
          </div>
        </div>

        {/* Right Auth Form */}
        <div className="min-w-0 [overflow-wrap:anywhere] p-5 sm:p-10 flex flex-col justify-center space-y-6">
          <div>
            <h2 className="text-lg font-bold text-white tracking-tight">
              {requires2fa ? "Two-Factor Verification" : "Sign in to Veydris"}
            </h2>
            <p className="text-xs text-slate-400 mt-1">
              {requires2fa
                ? "Enter your 6-digit authenticator code or a single-use backup recovery code."
                : "Use your workspace email and password."}
            </p>
          </div>

          {setupRequired && (
            <div className="p-3.5 rounded-xl bg-amber-500/10 border border-amber-500/30 text-amber-200 text-xs flex items-start gap-3">
              <Sparkles className="w-4 h-4 flex-shrink-0 text-amber-400 mt-0.5" />
              <div>
                <span className="font-semibold block text-white">First-Run Setup Required</span>
                No administrator account has been provisioned yet. Create your primary Super-Admin account to take ownership of this deployment.
                <Link
                  href={alternate}
                  className="inline-flex min-h-11 items-center gap-1 font-semibold text-brand-400 hover:text-brand-300 mt-2"
                >
                  Create Primary Super-Admin &rarr;
                </Link>
              </div>
            </div>
          )}

          {error && (
            <div
              role="alert"
              className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 flex items-center gap-2 text-xs text-rose-300"
            >
              <AlertCircle className="w-4 h-4 flex-shrink-0" />
              <span>{error}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            {!requires2fa ? (
              <>
                <div className="space-y-1.5">
                  <div className="flex flex-wrap items-center justify-between gap-x-2">
                    <label htmlFor="login-email" className="text-xs font-medium text-slate-300">
                      Work Email Address
                    </label>
                    {rememberedEmail && email === rememberedEmail && (
                      <button
                        type="button"
                        onClick={() => {
                          setEmail("");
                          setRememberedEmail(null);
                          emailInputRef.current?.focus();
                          try {
                            localStorage.removeItem("veydris_last_email");
                          } catch {
                            // Ignore
                          }
                        }}
                        className="min-h-11 text-xs text-slate-400 hover:text-white transition-colors"
                      >
                        Switch account
                      </button>
                    )}
                  </div>
                  <div className="relative">
                    <Mail className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                    <input
                      ref={emailInputRef}
                      id="login-email"
                      name="email"
                      type="email"
                      autoComplete="email"
                      required
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      placeholder="admin@yourcompany.com"
                      className={authInputClassName}
                    />
                  </div>
                </div>

                <div className="space-y-1.5">
                  <div className="flex flex-wrap items-center justify-between gap-x-2">
                    <label htmlFor="login-password" className="text-xs font-medium text-slate-300">
                      Password
                    </label>
                    {(setupRequired || publicRegEnabled) && (
                      <Link href={alternate} className="inline-flex min-h-11 items-center text-xs text-brand-300 hover:text-brand-200">
                        {setupRequired ? "First-time setup?" : "Create free workspace"}
                      </Link>
                    )}
                  </div>
                  <div className="relative">
                    <Lock className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                    <input
                      id="login-password"
                      name="password"
                      type="password"
                      autoComplete="current-password"
                      required
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder="Enter your account password"
                      className={authInputClassName}
                    />
                  </div>
                  {rememberedEmail && (
                    <p className="text-[11px] text-slate-400">
                      Last email prefilled safely. Browser password managers autofill your saved password without storing secrets in browser storage.
                    </p>
                  )}
                </div>
              </>
            ) : (
              <div className="space-y-1.5">
                <label htmlFor="login-totp" className="text-xs font-medium text-slate-300">
                  Authenticator Code or Backup Recovery Code
                </label>
                <div className="relative">
                  <KeyRound className="w-4 h-4 text-brand-400 absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    id="login-totp"
                    autoComplete="one-time-code"
                    aria-describedby="login-code-help"
                    type="text"
                    required
                    maxLength={12}
                    autoFocus
                    value={totpCode}
                    onChange={(e) => setTotpCode(e.target.value)}
                    placeholder="123456 or ABCD-EFGH"
                    className={`${authInputClassName} font-mono tracking-widest`}
                  />
                </div>
                <p id="login-code-help" className="text-xs text-slate-400 pt-1">
                  Lost your authenticator device? Enter any unused 8-character backup code issued during 2FA setup.
                </p>
                <button
                  type="button"
                  onClick={() => {
                    returnToEmail.current = true;
                    setRequires2fa(false);
                    setTotpCode("");
                    setError(null);
                  }}
                  className="min-h-11 text-left text-xs font-medium text-brand-300 hover:text-brand-200"
                >
                  &larr; Use a different account or re-enter password
                </button>
              </div>
            )}

            <AuthSubmitButton isLoading={isLoading}>
              {requires2fa ? "Verify & Enter Console" : "Sign In to Dashboard"}
            </AuthSubmitButton>
          </form>

          {setupRequired || publicRegEnabled ? (
            <p className="text-center text-xs text-slate-400 pt-2">
              {setupRequired ? "Need to claim initial ownership?" : "New to Veydris?"}{" "}
              <Link href={alternate} className="inline-flex min-h-11 items-center font-medium text-brand-300 hover:text-brand-200">
                {setupRequired ? "First-run setup" : "Create Free Workspace"}
              </Link>
            </p>
          ) : (
            <p className="text-center text-xs text-slate-400 pt-2">
              Invite-only workspace. Ask an Administrator for an account activation link.
            </p>
          )}
          <p className="text-center text-[11px] text-slate-400 leading-relaxed">
            Forgot your password? Ask an Admin for a 15-minute reset link in Settings &rarr; Access Control, or run{" "}
            <code className="text-slate-300 font-mono">veydris recover-admin</code> in your server shell.
          </p>
        </div>
      </div>
    </main>
  );
}
