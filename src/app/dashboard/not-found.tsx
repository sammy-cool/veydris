import Link from "next/link";
import { ShieldAlert, ArrowLeft } from "lucide-react";

/** Localized 404 page inside the SecOps Dashboard shell. */
export default function DashboardNotFound() {
  return (
    <div className="min-h-[60vh] flex items-center justify-center p-6">
      <div className="max-w-md w-full rounded-xl bg-navy-900 border border-navy-800 p-6 text-center space-y-4">
        <div className="w-12 h-12 rounded-xl bg-amber-500/10 border border-amber-500/30 text-amber-400 flex items-center justify-center mx-auto">
          <ShieldAlert className="w-6 h-6" />
        </div>
        <div className="space-y-1">
          <h1 className="text-lg font-bold text-white">Console Module Not Found</h1>
          <p className="text-xs text-slate-300 leading-relaxed">
            This dashboard route does not exist. Select a verified security console module from the sidebar or return to Overview.
          </p>
        </div>
        <Link
          href="/dashboard"
          className="inline-flex items-center justify-center gap-2 min-h-[44px] px-4 py-2 rounded-lg bg-brand-600 hover:bg-brand-700 text-white text-xs font-semibold transition-colors"
        >
          <ArrowLeft className="w-4 h-4" />
          <span>Return to Overview</span>
        </Link>
      </div>
    </div>
  );
}
