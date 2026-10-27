import React from "react";
import { cn } from "@/lib/utils";
import { Severity, VulnerabilityStatus } from "@/types";

interface BadgeProps {
  children: React.ReactNode;
  variant?: Severity | VulnerabilityStatus | "default" | "success" | "warning" | "danger" | "neutral" | "primary";
  className?: string;
}

export function Badge({ children, variant = "default", className }: BadgeProps) {
  let colorClasses = "bg-slate-800 text-slate-300 border-slate-700";

  switch (variant) {
    case "primary":
      colorClasses = "bg-brand-500/10 text-brand-400 border-brand-500/20";
      break;
    case "CRITICAL":
    case "danger":
      colorClasses = "bg-red-500/10 text-red-400 border-red-500/20";
      break;
    case "HIGH":
      colorClasses = "bg-orange-500/10 text-orange-400 border-orange-500/20";
      break;
    case "MEDIUM":
      colorClasses = "bg-amber-500/10 text-amber-400 border-amber-500/20";
      break;
    case "LOW":
      colorClasses = "bg-cyan-500/10 text-cyan-400 border-cyan-500/20";
      break;
    case "INFO":
      colorClasses = "bg-blue-500/10 text-blue-400 border-blue-500/20";
      break;
    case "RESOLVED":
    case "success":
      colorClasses = "bg-emerald-500/10 text-emerald-400 border-emerald-500/20";
      break;
    case "OPEN":
    case "warning":
      colorClasses = "bg-amber-500/10 text-amber-400 border-amber-500/20";
      break;
    case "IN_REVIEW":
      colorClasses = "bg-amber-500/10 text-amber-400 border-amber-500/20";
      break;
    case "FALSE_POSITIVE":
    case "neutral":
    case "default":
      colorClasses = "bg-slate-800 text-slate-400 border-slate-700";
      break;
  }

  return (
    <span
      className={cn(
        "inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-semibold border tracking-wide",
        colorClasses,
        className
      )}
    >
      {children}
    </span>
  );
}
