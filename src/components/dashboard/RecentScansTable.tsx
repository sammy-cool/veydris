"use client";

import React from "react";
import Link from "next/link";
import { Globe, ArrowUpRight } from "lucide-react";
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/Card";
import { Badge } from "@/components/ui/Badge";
import { ScanJobDto } from "@/types";
import { formatDuration, formatDate } from "@/lib/utils";

function renderRecentScanRows(recentScans: ScanJobDto[], isLoading: boolean, unavailable: boolean) {
  if (unavailable) return <tr><td colSpan={7} className="py-8 text-center text-slate-300">Scan records unavailable for this scope.</td></tr>;
  if (isLoading && recentScans.length === 0) {
    return (
      <tr>
        <td colSpan={7} className="py-8 text-center text-slate-300">
          Loading scan records…
        </td>
      </tr>
    );
  }
  if (recentScans.length === 0) {
    return (
      <tr>
        <td colSpan={7} className="py-8 text-center text-slate-300">
          No scan records in this scope. Simulations are available from the Scans page.
        </td>
      </tr>
    );
  }
  return recentScans.map((scan) => (
    <tr key={scan.id} className="hover:bg-navy-850/50 transition-colors">
      <td className="py-3.5 px-5 font-medium text-white">
        <div className="flex items-center gap-2">
          <Globe className="w-3.5 h-3.5 text-brand-400 shrink-0" />
          <span>{scan.targetName}</span>
        </div>
      </td>
      <td className="py-3.5 px-5 font-mono text-slate-400">{scan.profile}</td>
      <td className="py-3.5 px-5">
        <Badge variant={scan.status === "COMPLETED" ? "success" : "warning"}>
          {scan.status}
        </Badge>
      </td>
      <td className="py-3.5 px-5">
        {scan.status === "SIMULATED" ? "Sample only" : `${scan.findingsCount} findings`}
      </td>
      <td className="py-3.5 px-5 font-mono text-slate-400">{formatDuration(scan.durationSec)}</td>
      <td className="py-3.5 px-5 text-slate-400">{formatDate(scan.completedAt || scan.createdAt)}</td>
      <td className="py-3.5 px-5 text-right">
        {scan.status === "COMPLETED" && <Link
          href={`/dashboard/vulnerabilities?targetId=${encodeURIComponent(scan.targetId)}`}
          className="inline-flex items-center justify-center min-h-[44px] sm:min-h-0 sm:h-8 px-2.5 text-[11px] font-medium rounded-lg border border-navy-700 text-slate-300 hover:bg-navy-800 hover:text-white transition-colors"
        >
          Triage Findings
        </Link>}
      </td>
    </tr>
  ));
}

export function RecentScansTable({
  recentScans,
  isLoading = false,
  unavailable = false,
}: {
  recentScans: ScanJobDto[];
  isLoading?: boolean;
  unavailable?: boolean;
}) {
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>Recent scan records</CardTitle>
          <p className="text-xs text-slate-400 mt-0.5">Stored execution history, including labelled simulations</p>
        </div>
        <Link
          href="/dashboard/scans"
          className="inline-flex items-center justify-center min-h-[44px] sm:min-h-0 sm:h-9 px-3 text-xs font-medium rounded-lg text-brand-400 hover:text-brand-300 hover:bg-navy-800 transition-colors"
        >
          View All Scans
          <ArrowUpRight className="w-3.5 h-3.5 ml-1" />
        </Link>
      </CardHeader>
      <CardContent className="p-0 overflow-x-auto">
        <table className="w-full text-left text-xs text-slate-300">
          <thead className="bg-navy-950 text-slate-400 border-b border-navy-800 uppercase tracking-wider text-[10px]">
            <tr>
              <th className="py-3 px-5">Target Domain</th>
              <th className="py-3 px-5">Scan Profile</th>
              <th className="py-3 px-5">Execution Status</th>
              <th className="py-3 px-5">Findings</th>
              <th className="py-3 px-5">Duration</th>
              <th className="py-3 px-5">Completed At</th>
              <th className="py-3 px-5 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-navy-800">
            {renderRecentScanRows(recentScans, isLoading, unavailable)}
          </tbody>
        </table>
      </CardContent>
    </Card>
  );
}
