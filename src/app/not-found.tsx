import Link from "next/link";
import { ShieldAlert, ArrowLeft } from "lucide-react";

export default function NotFound() {
  return (
    <div className="min-h-screen bg-navy-950 flex flex-col items-center justify-center p-6 text-center">
      <div className="w-16 h-16 rounded-2xl bg-brand-500/10 border border-brand-500/20 flex items-center justify-center text-brand-400 mb-6 shadow-xl shadow-brand-500/10">
        <ShieldAlert className="w-8 h-8" />
      </div>
      <span className="text-xs font-mono px-3 py-1 rounded-full bg-navy-900 border border-navy-800 text-slate-400 uppercase tracking-widest mb-3">
        404 • Resource Not Found
      </span>
      <h1 className="text-3xl sm:text-4xl font-extrabold text-white tracking-tight mb-2">
        Endpoint Outside Monitored Perimeter
      </h1>
      <p className="text-sm text-slate-400 max-w-md mx-auto mb-8 leading-relaxed">
        The route you are attempting to access does not exist or has been relocated within the SecOps console.
      </p>
      <div className="flex flex-wrap justify-center items-center gap-3">
        <Link
          href="/dashboard"
          prefetch={false}
          className="inline-flex items-center justify-center gap-2 min-h-[44px] px-4 py-2 text-sm font-medium rounded-lg bg-brand-600 hover:bg-brand-500 text-white shadow-lg shadow-brand-600/20 transition-all focus:outline-none focus:ring-2 focus:ring-brand-500/40"
        >
          <ArrowLeft className="w-4 h-4" />
          <span>Return to Dashboard</span>
        </Link>
        <Link
          href="/"
          className="inline-flex items-center justify-center min-h-[44px] px-4 py-2 text-sm font-medium rounded-lg border border-navy-700 bg-transparent hover:bg-navy-800 text-slate-300 transition-all focus:outline-none focus:ring-2 focus:ring-brand-500/40"
        >
          Home Perimeter
        </Link>
      </div>
    </div>
  );
}
