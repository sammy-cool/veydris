"use client";

import React, { Suspense, useEffect, useRef, useState } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Shield, Lock, ArrowRight, AlertCircle, CheckCircle2, KeyRound } from "lucide-react";
import { BrandLogo } from "@/components/ui/BrandLogo";
import { Button } from "@/components/ui/Button";
import { normalizeRbacRole, ROLE_CAPABILITIES } from "@/config/rbac";

interface TokenMetadata {
  valid: boolean;
  email: string;
  name: string;
  role: string;
  purpose: string;
  expiresAt: string;
}

function cacheRecoverySession(data: { requiresLogin?: boolean; email?: unknown; user?: unknown }) {
  try {
    if (data.requiresLogin) {
      localStorage.removeItem("veydris_user");
      if (typeof data.email === "string") localStorage.setItem("veydris_last_email", data.email);
      return;
    }
    if (data.user) localStorage.setItem("veydris_user", JSON.stringify(data.user));
  } catch {
    // The server result remains valid when browser storage is unavailable.
  }
}

function RecoveryLinkForm() {
  const token = useSearchParams().get("token") || "";
  return <ResetPasswordForm key={token} token={token} />;
}

function ResetPasswordForm({ token }: Readonly<{ token: string }>) {
  const [meta, setMeta] = useState<TokenMetadata | null>(null);
  const [validating, setValidating] = useState(true);
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [passwordUpdated, setPasswordUpdated] = useState(false);
  const submitRequest = useRef<AbortController | null>(null);

  useEffect(() => {
    if (!token) {
      setValidating(false);
      setError("Missing recovery token. Request a fresh link from your workspace administrator.");
      return;
    }

    const controller = new AbortController();
    fetch(`/api/auth/recovery?token=${encodeURIComponent(token)}`, { signal: controller.signal })
      .then(async (res) => {
        const data = await res.json().catch(() => null);
        if (!res.ok) {
          throw new Error(data?.error || "Invalid or expired recovery token.");
        }
        if (!controller.signal.aborted) setMeta(data);
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        setError(err instanceof Error ? err.message : "Failed to validate recovery link.");
      })
      .finally(() => {
        if (!controller.signal.aborted) setValidating(false);
      });
    return () => {
      controller.abort();
      submitRequest.current?.abort();
    };
  }, [token]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (submitRequest.current) return;
    setError(null);

    if (password.length < 8) {
      setError("Password must be at least 8 characters long.");
      return;
    }
    if (password !== confirmPassword) {
      setError("Passwords do not match.");
      return;
    }

    const controller = new AbortController();
    submitRequest.current = controller;
    setSubmitting(true);
    try {
      const res = await fetch("/api/auth/recovery", {
        method: "POST",
        signal: controller.signal,
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token, password }),
      });
      const data = await res.json().catch(() => null);
      if (controller.signal.aborted) return;
      if (!res.ok || !data?.success) {
        setError(data?.error || "Failed to update password.");
        return;
      }
      cacheRecoverySession(data);
      if (data.requiresLogin) {
        setPassword("");
        setConfirmPassword("");
        setPasswordUpdated(true);
        return;
      }
      window.location.assign("/dashboard");
    } catch (err: unknown) {
      if (!controller.signal.aborted) {
        setError(err instanceof Error ? err.message : "Network error updating password.");
      }
    } finally {
      submitRequest.current = null;
      if (!controller.signal.aborted) setSubmitting(false);
    }
  };

  if (validating) {
    return (
      <div className="p-6 text-center text-xs text-slate-400">
        Verifying cryptographic recovery token...
      </div>
    );
  }

  if (passwordUpdated) {
    return (
      <div role="status" className="space-y-4">
        <h1 className="text-lg font-bold text-white flex items-center gap-2">
          <CheckCircle2 className="w-5 h-5 text-emerald-400" />
          Password updated
        </h1>
        <p className="text-sm text-slate-300">
          Sign in with your new password to continue. If two-factor authentication is enabled,
          you will also need your authenticator or a recovery code.
        </p>
        <Link
          href="/login"
          className="inline-flex items-center gap-2 text-sm font-semibold text-brand-400 hover:text-brand-300"
        >
          Continue to sign in
          <ArrowRight className="w-4 h-4" />
        </Link>
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-lg font-bold text-white tracking-tight flex items-center gap-2">
          <KeyRound className="w-4 h-4 text-brand-400" />
          <span>{meta?.purpose === "INVITE" ? "Activate SecOps Account" : "Reset Account Password"}</span>
        </h1>
        {meta && (
          <p className="text-xs text-slate-400 mt-1">
            Account: <span className="text-white font-semibold">{meta.email}</span> &bull; Assigned Role:{" "}
            <span className="text-brand-400 font-mono font-semibold">{meta.role}</span>
          </p>
        )}
      </div>

      {error && (
        <div
          role="alert"
          className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 flex items-center gap-2 text-xs text-rose-400"
        >
          <AlertCircle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {meta ? (
        <form onSubmit={handleSubmit} className="space-y-4">
          <div className="p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/20 text-xs text-emerald-300 flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-400" />
            <span>Single-use token verified. Prior sessions will be revoked upon confirmation.</span>
          </div>

          {(() => {
            const spec = ROLE_CAPABILITIES[normalizeRbacRole(meta.role)];
            return (
              <div className="p-3 rounded-lg bg-navy-950 border border-navy-800 space-y-1.5 text-xs">
                <div className="font-semibold text-white">
                  Assigned Access Level: <span className="text-brand-400 font-mono">{spec.role}</span> ({spec.title})
                </div>
                <ul className="list-disc pl-4 space-y-0.5 text-[11px] text-slate-400">
                  {spec.permissions.map((perm) => (
                    <li key={perm}>{perm}</li>
                  ))}
                </ul>
              </div>
            );
          })()}

          <div className="space-y-1.5">
            <label htmlFor="reset-password" className="text-xs font-medium text-slate-300">
              New Master Password
            </label>
            <div className="relative">
              <Lock className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                id="reset-password"
                type="password"
                required
                minLength={8}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Minimum 8 characters"
                className="w-full h-10 pl-9 pr-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-brand-500"
              />
            </div>
          </div>

          <div className="space-y-1.5">
            <label htmlFor="reset-password-confirm" className="text-xs font-medium text-slate-300">
              Confirm Password
            </label>
            <div className="relative">
              <Lock className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                id="reset-password-confirm"
                type="password"
                required
                minLength={8}
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                placeholder="Re-enter new password"
                className="w-full h-10 pl-9 pr-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-brand-500"
              />
            </div>
          </div>

          <Button type="submit" variant="primary" className="w-full" isLoading={submitting}>
            {meta.purpose === "INVITE" ? "Activate account" : "Update password"}
            <ArrowRight className="w-4 h-4 ml-2" />
          </Button>
        </form>
      ) : (
        <div className="pt-2">
          <Link
            href="/login"
            className="text-xs text-brand-400 hover:text-brand-300 font-medium inline-flex items-center gap-1"
          >
            Return to Sign In &rarr;
          </Link>
        </div>
      )}
    </div>
  );
}

export default function ResetPasswordPage() {
  return (
    <main className="min-h-screen bg-navy-950 flex items-center justify-center p-4 sm:p-6">
      <div className="w-full max-w-md rounded-2xl bg-navy-900 border border-navy-800 shadow-2xl p-6 sm:p-8 space-y-6">
        <div className="flex items-center justify-between">
          <Link href="/">
            <BrandLogo size="sm" />
          </Link>
          <span className="text-[11px] text-slate-400 flex items-center gap-1">
            <Shield className="w-3.5 h-3.5 text-brand-400" />
            Zero-Trust Recovery
          </span>
        </div>

        <Suspense
          fallback={
            <div className="p-6 text-center text-xs text-slate-400">Loading recovery workflow...</div>
          }
        >
          <RecoveryLinkForm />
        </Suspense>
      </div>
    </main>
  );
}
