"use client";

import React, { useEffect } from "react";
import { safeErrorReference } from "@/lib/dashboard/errorReference";
import Link from "next/link";
import { RefreshCw, Home, ShieldAlert } from "lucide-react";
import { Button } from "@/components/ui/Button";

interface DashboardErrorProps {
  error: Error & { digest?: string };
  reset: () => void;
}

export default function DashboardError({ error, reset }: DashboardErrorProps) {
  const reference = safeErrorReference(error.digest);
  useEffect(() => {
    console.error("Dashboard view interrupted", reference ?? "No diagnostic reference");
  }, [reference]);

  return (
    <div className="min-h-[70vh] flex items-center justify-center p-6">
      <div className="max-w-md w-full bg-navy-900 border border-red-500/30 rounded-2xl p-8 shadow-2xl shadow-red-950/20 text-center relative overflow-hidden">
        {/* Glow accent */}
        <div className="absolute -top-12 -right-12 w-32 h-32 bg-red-500/10 rounded-full blur-2xl pointer-events-none" />
        <div className="absolute -bottom-12 -left-12 w-32 h-32 bg-brand-500/10 rounded-full blur-2xl pointer-events-none" />

        <div className="w-16 h-16 rounded-2xl bg-red-500/10 border border-red-500/20 flex items-center justify-center mx-auto mb-6 text-red-400">
          <ShieldAlert className="w-8 h-8" />
        </div>

        <h2 className="text-xl font-bold text-white mb-2 tracking-tight">
          Dashboard View Interrupted
        </h2>
        
        <p className="text-xs text-slate-400 mb-6 leading-relaxed">
          This view could not load. Retry the view or return to Overview. The outcome of any interrupted operation is unknown; check its recorded status before repeating it.
        </p>

        {reference && <p className="text-xs text-slate-400 mb-6">Reference: {reference}</p>}

        <div className="flex flex-col sm:flex-row items-center justify-center gap-3">
          <Button
            onClick={() => reset()}
            variant="primary"
            size="sm"
            className="w-full sm:w-auto gap-2"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Retry View
          </Button>

          <Link href="/dashboard" className="w-full sm:w-auto min-h-[44px] inline-flex items-center justify-center gap-2 px-3 rounded-lg border border-navy-700 text-xs font-medium text-slate-300 hover:text-white hover:bg-navy-800">
            <Home className="w-3.5 h-3.5" />
            Return to Overview
          </Link>
        </div>
      </div>
    </div>
  );
}
