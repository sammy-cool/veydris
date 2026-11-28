import React from "react";
import { Shield } from "lucide-react";
import { BRAND } from "@/config/brand";

export default function GlobalLoading() {
  return (
    <div className="min-h-screen bg-slate-950 flex flex-col items-center justify-center p-4">
      <div className="relative flex items-center justify-center mb-4">
        {/* Radar ping animation */}
        <div className="absolute w-16 h-16 rounded-full bg-indigo-500/20 animate-ping" />
        <div className="w-12 h-12 rounded-2xl bg-indigo-600/10 border border-indigo-500/30 flex items-center justify-center text-indigo-400 relative z-10 shadow-lg shadow-indigo-500/10">
          <Shield className="w-6 h-6 animate-pulse text-indigo-400" />
        </div>
      </div>
      <p className="text-xs font-mono uppercase tracking-widest text-slate-400 animate-pulse">
        Initializing {BRAND.name} Security Engine...
      </p>
    </div>
  );
}
