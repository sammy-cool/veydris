"use client";

import React, { useEffect } from "react";
import { AlertTriangle, RotateCcw } from "lucide-react";

export default function GlobalError({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  useEffect(() => {
    console.error("Veydris Root Layout Exception:", error);
  }, [error]);

  return (
    <html lang="en">
      <body className="min-h-screen bg-slate-950 text-slate-100 flex items-center justify-center p-4 antialiased">
        <div className="w-full max-w-md bg-slate-900 border border-red-500/30 rounded-2xl p-6 md:p-8 shadow-2xl relative overflow-hidden">
          <div className="flex items-center gap-3 mb-4">
            <div className="w-12 h-12 rounded-xl bg-red-500/10 border border-red-500/20 flex items-center justify-center text-red-400">
              <AlertTriangle className="w-6 h-6" />
            </div>
            <div>
              <h1 className="text-xl font-bold tracking-tight text-white">System Error</h1>
              <p className="text-xs text-slate-400">Root application layout error intercepted</p>
            </div>
          </div>

          <div className="bg-slate-950/70 border border-slate-800 rounded-lg p-3 text-xs font-mono text-slate-300 break-words mb-6 max-h-32 overflow-y-auto">
            {error.message || "An unexpected error occurred in the core layout."}
            {error.digest && (
              <div className="text-[10px] text-slate-500 mt-1">Digest: {error.digest}</div>
            )}
          </div>

          <button
            type="button"
            onClick={() => reset()}
            className="w-full min-h-[44px] flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-white font-medium text-xs transition-colors shadow-lg shadow-indigo-600/20"
          >
            <RotateCcw className="w-4 h-4" />
            Recover Application
          </button>
        </div>
      </body>
    </html>
  );
}
