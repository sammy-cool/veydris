"use client";

import React, { useEffect } from "react";
import Link from "next/link";
import { AlertTriangle, RefreshCw, Home, ShieldAlert } from "lucide-react";
import { Button } from "@/components/ui/Button";

interface DashboardErrorProps {
  error: Error & { digest?: string };
  reset: () => void;
}

export default function DashboardError({ error, reset }: DashboardErrorProps) {
  useEffect(() => {
    // Log error to telemetry or console
    console.error("[DashboardErrorBoundary] Unhandled error in dashboard view:", error);
  }, [error]);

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
          An unexpected boundary anomaly occurred in this dashboard module. Your security data and active audit runs remain safe and persistent.
        </p>

        {error.message && (
          <div className="bg-navy-950 border border-navy-800 rounded-lg p-3 mb-6 text-left overflow-x-auto">
            <div className="text-[10px] uppercase font-mono text-slate-500 mb-1 flex items-center gap-1.5">
              <AlertTriangle className="w-3 h-3 text-amber-400" />
              Diagnostic Trace
            </div>
            <code className="text-[11px] font-mono text-red-300 break-all">
              {error.message}
            </code>
            {error.digest && (
              <div className="text-[10px] text-slate-600 font-mono mt-1">
                Digest: {error.digest}
              </div>
            )}
          </div>
        )}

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

          <Link href="/dashboard" className="w-full sm:w-auto">
            <Button
              variant="outline"
              size="sm"
              className="w-full sm:w-auto gap-2 text-slate-300"
            >
              <Home className="w-3.5 h-3.5" />
              Return to Overview
            </Button>
          </Link>
        </div>
      </div>
    </div>
  );
}
