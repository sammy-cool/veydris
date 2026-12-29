"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  CheckCircle2,
  Code2,
  Compass,
  FileCheck,
  Globe,
  PackageCheck,
  Radio,
  ShieldCheck,
  ArrowRight,
  Clock,
} from "lucide-react";
import { Modal } from "@/components/ui/Modal";
import { Button, getButtonClassName } from "@/components/ui/Button";
import { Badge } from "@/components/ui/Badge";
import { useCurrentUser } from "@/hooks/useCurrentUser";
import { isOperatorOrAdmin } from "@/config/rbac";
import { BRAND } from "@/config/brand";

interface OnboardingProgress {
  targetsCount: number;
  scansCount: number;
  sastCount: number;
}

const STEP_ITEMS = [
  {
    id: "step-target",
    stepNumber: "01",
    title: "Register an authorized asset",
    description:
      "Add a URL to your inventory. Registration alone does not verify ownership, reachability or permission to test.",
    href: "/dashboard/targets",
    cta: "Add Target",
    icon: Globe,
    isComplete: (p: OnboardingProgress) => p.targetsCount > 0,
  },
  {
    id: "step-scan",
    stepNumber: "02",
    title: "Explore a sample simulation",
    description:
      "Inspect labelled sample results. Live network assessments are paused; a simulation does not assess the target.",
    href: "/dashboard/scans",
    cta: "View scan records",
    icon: Radio,
    isComplete: (p: OnboardingProgress) => p.scansCount > 0,
  },
  {
    id: "step-sast",
    stepNumber: "03",
    title: "Inspect supplied source code",
    description:
      "Review local analysis and rule matches. Separately inspect supplied Sonar evidence and dependency manifests; results are not comprehensive security assessments.",
    href: "/dashboard/code-analysis",
    cta: "Code & SAST",
    icon: Code2,
    isComplete: (p: OnboardingProgress) => p.sastCount > 0,
  },
  {
    id: "step-compliance",
    stepNumber: "04",
    title: "Review and export evidence",
    description:
      "Review selected framework associations and export recorded findings. Missing evidence remains unassessed.",
    href: "/dashboard/compliance",
    cta: "View Compliance",
    icon: FileCheck,
    isComplete: () => false,
  },
] as const;

export function OnboardingModal() {
  const pathname = usePathname();
  const user = useCurrentUser();
  const canOperate = isOperatorOrAdmin(user.role);

  const [isOpen, setIsOpen] = useState(false);
  const [progress, setProgress] = useState<OnboardingProgress | null>(null);

  const dismissKey = `veydris_onboarding_dismissed_${user.workspaceId}_${user.email}`;
  const laterKey = `veydris_onboarding_later_${user.workspaceId}_${user.email}`;

  const loadProgress = async (signal?: AbortSignal) => {
    try {
      const res = await fetch("/api/stats", { signal });
      if (!res.ok) return null;
      const data = await res.json().catch(() => null);
      if (!data || signal?.aborted || typeof data.totalTargets !== "number") return null;
      const nextProgress: OnboardingProgress = {
        targetsCount: typeof data.totalTargets === "number" ? data.totalTargets : 0,
        scansCount: Array.isArray(data.recentScans) ? data.recentScans.length : 0,
        sastCount: typeof data.codeQuality?.totalAudits === "number" ? data.codeQuality.totalAudits : 0,
      };
      setProgress(nextProgress);
      return nextProgress;
    } catch {
      return null;
    }
  };

  // Manual open via Sidebar, TopHeader, or Command Palette ("veydris:open-onboarding")
  useEffect(() => {
    let controller: AbortController | undefined;
    const handleOpen = () => {
      controller?.abort();
      controller = new AbortController();
      setProgress(null);
      void loadProgress(controller.signal);
      setIsOpen(true);
    };
    window.addEventListener("veydris:open-onboarding", handleOpen);
    return () => {
      controller?.abort();
      window.removeEventListener("veydris:open-onboarding", handleOpen);
    };
  }, []);

  // Auto-open once for brand-new workspaces on Overview (/dashboard) unless reminded later or opted out
  useEffect(() => {
    if (!user.loaded || !user.workspaceId || pathname !== "/dashboard") return;
    try {
      if (localStorage.getItem(dismissKey) === "1" || sessionStorage.getItem(laterKey) === "1") {
        return;
      }
    } catch {
      return;
    }

    const controller = new AbortController();
    let timerId: ReturnType<typeof setTimeout> | null = null;

    void loadProgress(controller.signal).then((stats) => {
      if (!controller.signal.aborted && stats && stats.targetsCount === 0) {
        timerId = setTimeout(() => {
          // Do not interrupt if the user already opened Command Palette or another dialog
          if (document.querySelector('[role="dialog"]')) return;
          setIsOpen(true);
        }, 350);
      }
    });

    return () => {
      controller.abort();
      if (timerId) clearTimeout(timerId);
    };
  }, [user.loaded, user.workspaceId, pathname, dismissKey, laterKey]);

  const handleRemindLater = () => {
    try {
      sessionStorage.setItem(laterKey, "1");
    } catch {
      // Ignore restricted storage
    }
    setIsOpen(false);
  };

  const handleDontShowAgain = () => {
    try {
      localStorage.setItem(dismissKey, "1");
    } catch {
      // Ignore restricted storage
    }
    setIsOpen(false);
  };

  return (
    <Modal
      isOpen={isOpen}
      onClose={handleRemindLater}
      title={`Welcome to ${BRAND.name} Security Console`}
      description="Four ways to organize and review evidence. Live scanning is paused."
      className="max-w-2xl"
    >
      <div className="space-y-4">
        {/* Workspace & Scope Strip */}
        <div className="p-3 rounded-xl bg-navy-950 border border-navy-800 flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="flex items-center gap-2 min-w-0">
            <Compass className="w-4 h-4 text-brand-400 shrink-0" />
            <span className="text-slate-300 truncate">
              Workspace: <strong className="text-white">{user.workspaceName || "Security Workspace"}</strong>
            </span>
            <Badge variant="INFO">{user.role}</Badge>
          </div>
          <span className="text-[11px] text-slate-400">
            {progress ? `${progress.targetsCount} targets · ${progress.scansCount} recent scan records · ${progress.sastCount} code analyses` : "Workspace record counts unavailable"}
          </span>
        </div>

        {/* Interactive 4-Step Guide */}
        <div className="space-y-2.5">
          {STEP_ITEMS.map((step) => {
            const completed = progress !== null && step.isComplete(progress);
            const Icon = step.icon;
            return (
              <div
                key={step.id}
                className={`p-3.5 rounded-xl border transition-colors flex flex-col sm:flex-row sm:items-center justify-between gap-3 ${
                  completed
                    ? "bg-emerald-950/20 border-emerald-500/30"
                    : "bg-navy-950/70 border-navy-800 hover:border-brand-500/40"
                }`}
              >
                <div className="flex items-start gap-3 min-w-0">
                  <div
                    className={`w-9 h-9 rounded-lg border flex items-center justify-center shrink-0 ${
                      completed
                        ? "bg-emerald-500/15 border-emerald-500/30 text-emerald-400"
                        : "bg-brand-500/10 border-brand-500/25 text-brand-400"
                    }`}
                  >
                    {completed ? (
                      <CheckCircle2 className="w-4 h-4" />
                    ) : (
                      <Icon className="w-4 h-4" />
                    )}
                  </div>
                  <div className="space-y-0.5 min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-[10px] font-bold text-slate-400">
                        STEP {step.stepNumber}
                      </span>
                      <span className="text-xs font-semibold text-white">{step.title}</span>
                      {completed && <Badge variant="INFO">Records exist</Badge>}
                    </div>
                    <p className="text-[11px] text-slate-400 leading-relaxed">{step.description}</p>
                  </div>
                </div>

                <Link href={step.href} onClick={() => setIsOpen(false)} className={getButtonClassName({ size: "sm", variant: "outline", className: "shrink-0 w-full sm:w-auto gap-1.5 min-h-[44px]" })}>
                    <span>{step.cta}</span>
                    <ArrowRight className="w-3.5 h-3.5" />
                </Link>
              </div>
            );
          })}
        </div>

        {/* Helpful Secondary Links + Authorization Notice */}
        <div className="p-3 rounded-lg bg-brand-950/25 border border-brand-500/20 flex items-start gap-2.5 text-[11px] text-slate-300">
          <ShieldCheck className="w-4 h-4 text-brand-400 shrink-0 mt-0.5" />
          <div className="space-y-1">
            <p className="leading-relaxed">
              <strong className="text-white">Authorization and evidence:</strong> Only register assets you are authorized to manage. Recorded results and simulations are not proof of security. Tip: press{" "}
              <kbd className="px-1.5 py-0.5 rounded bg-navy-900 border border-navy-700 font-mono text-[10px] text-slate-200">
                Ctrl+K
              </kbd>{" "}
              /{" "}
              <kbd className="px-1.5 py-0.5 rounded bg-navy-900 border border-navy-700 font-mono text-[10px] text-slate-200">
                ⌘K
              </kbd>{" "}
              anywhere for quick navigation, or open{" "}
              <Link
                href="/dashboard/supply-chain"
                onClick={() => setIsOpen(false)}
                className="text-brand-400 hover:text-brand-300 underline"
              >
                SBOM &amp; Supply Chain
              </Link>{" "}
              directly.
            </p>
            {!canOperate && (
              <p className="text-amber-300">
                Your account has read-only AUDITOR permissions; mutating actions require OPERATOR or ADMIN.
              </p>
            )}
          </div>
        </div>

        {/* Footer Preferences: Later vs Never Auto-Open vs Start */}
        <div className="pt-3 border-t border-navy-800 flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
          <div className="flex flex-wrap items-center gap-2">
            <Button
              type="button"
              size="sm"
              variant="ghost"
              onClick={handleRemindLater}
              className="text-xs gap-1.5 text-slate-300 hover:text-white"
            >
              <Clock className="w-3.5 h-3.5" />
              <span>Remind Me Later</span>
            </Button>
            <Button
              type="button"
              size="sm"
              variant="ghost"
              onClick={handleDontShowAgain}
              className="text-xs text-slate-400 hover:text-white"
            >
              Don&apos;t Show Automatically
            </Button>
          </div>

          <Link
            href={progress?.targetsCount ? "/dashboard/scans" : "/dashboard/targets"}
            onClick={() => setIsOpen(false)}
            className={getButtonClassName({ size: "sm", variant: "primary", className: "shrink-0 w-full sm:w-auto gap-1.5" })}
          >
              <PackageCheck className="w-3.5 h-3.5" />
              <span>{progress?.targetsCount ? "View scan records" : "Open target inventory"}</span>
              <ArrowRight className="w-3.5 h-3.5" />
          </Link>
        </div>
      </div>
    </Modal>
  );
}
