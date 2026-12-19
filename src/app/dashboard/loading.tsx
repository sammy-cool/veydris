import React from "react";

export default function DashboardLoading() {
  return (
    <div role="status" aria-label="Loading dashboard" className="p-4 sm:p-6 md:p-8 space-y-8 animate-pulse max-w-7xl mx-auto">
      {/* Header Skeleton */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-6 border-b border-navy-800">
        <div className="space-y-2">
          <div className="h-7 w-48 bg-navy-800/80 rounded-lg" />
          <div className="h-4 w-72 max-w-full bg-navy-850 rounded" />
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <div className="h-9 w-28 bg-navy-850 rounded-lg" />
          <div className="h-9 w-32 bg-navy-800 rounded-lg" />
        </div>
      </div>

      {/* KPI Cards Grid Skeleton */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {[1, 2, 3, 4].map((i) => (
          <div key={i} className="bg-navy-900 border border-navy-800 rounded-xl p-5 space-y-3">
            <div className="flex items-center justify-between">
              <div className="h-3 w-24 bg-navy-800 rounded" />
              <div className="w-8 h-8 rounded-lg bg-navy-850" />
            </div>
            <div className="h-8 w-20 bg-navy-800 rounded" />
            <div className="h-2 w-full bg-navy-850 rounded-full" />
          </div>
        ))}
      </div>

      {/* Main Content Skeleton */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 bg-navy-900 border border-navy-800 rounded-xl p-6 space-y-4">
          <div className="h-5 w-40 bg-navy-800 rounded" />
          <div className="h-64 bg-navy-950/60 rounded-lg border border-navy-850" />
        </div>
        <div className="bg-navy-900 border border-navy-800 rounded-xl p-6 space-y-4">
          <div className="h-5 w-32 bg-navy-800 rounded" />
          <div className="space-y-3">
            {[1, 2, 3].map((j) => (
              <div key={j} className="h-14 bg-navy-950/60 rounded-lg border border-navy-850" />
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
