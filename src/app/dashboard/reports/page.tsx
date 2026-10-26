"use client";

import React, { useState } from "react";
import {
  FileText,
  Download,
  CheckCircle2,
  AlertTriangle,
  Printer,
  ShieldCheck,
  FileSpreadsheet,
  FileCode,
} from "lucide-react";
import { TopHeader } from "@/components/layout/TopHeader";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/Card";

export default function ReportsPage() {
  const [downloadingFormat, setDownloadingFormat] = useState<string | null>(null);

  const frameworks = [
    {
      id: "owasp",
      name: "OWASP Top 10 (2021)",
      complianceScore: 85,
      passingControls: 8,
      totalControls: 10,
      description: "Standard security benchmark for web application risks and common vulnerabilities.",
      controls: [
        { id: "A01", name: "Broken Access Control", status: "PASS", note: "Authorization checks validated" },
        { id: "A02", name: "Cryptographic Failures", status: "PASS", note: "TLS 1.3 enforced on perimeter" },
        { id: "A03", name: "Injection", status: "WARN", note: "SQL query parameter flagged on staging" },
        { id: "A04", name: "Insecure Design", status: "PASS", note: "Design threat analysis passed" },
        { id: "A05", name: "Security Misconfiguration", status: "FAIL", note: "Missing Content-Security-Policy" },
        { id: "A06", name: "Vulnerable Components", status: "PASS", note: "Zero critical CVEs in packages" },
        { id: "A07", name: "Identification & Authentication", status: "PASS", note: "Session hardening active" },
        { id: "A08", name: "Software & Data Integrity", status: "PASS", note: "Signed CI commits verified" },
        { id: "A09", name: "Security Logging & Monitoring", status: "PASS", note: "Heuristic scan logs retained" },
        { id: "A10", name: "Server-Side Request Forgery", status: "PASS", note: "Egress firewall rules enabled" },
      ],
    },
    {
      id: "soc2",
      name: "SOC 2 Type II Security Readiness",
      complianceScore: 92,
      passingControls: 14,
      totalControls: 15,
      description: "Trust Services Criteria evaluation for data confidentiality, integrity, and availability.",
      controls: [
        { id: "CC6.1", name: "Logical Access Controls", status: "PASS", note: "Role-based access enforced" },
        { id: "CC6.6", name: "Perimeter Vulnerability Scanning", status: "PASS", note: "Continuous DAST active" },
        { id: "CC7.1", name: "Vulnerability Remediation Tracking", status: "PASS", note: "CVSS tracking enabled" },
        { id: "CC7.2", name: "Security Incident Anomaly Detection", status: "WARN", note: "Alert webhooks configured" },
      ],
    },
  ];

  const handleDownloadCsv = () => {
    setDownloadingFormat("csv");
    window.location.href = "/api/reports?format=csv";
    setTimeout(() => setDownloadingFormat(null), 1000);
  };

  const handleDownloadJson = async () => {
    setDownloadingFormat("json");
    try {
      const res = await fetch("/api/reports?format=json");
      const data = await res.json();
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `veydris-compliance-report-${new Date().toISOString().split("T")[0]}.json`;
      a.click();
      URL.revokeObjectURL(url);
    } finally {
      setDownloadingFormat(null);
    }
  };

  const handlePrintPdf = () => {
    window.print();
  };

  return (
    <div className="flex flex-col min-h-screen">
      <TopHeader
        title="Compliance & Regulatory Reports"
        description="Audit scorecards, gap analysis, and one-click compliance export engine"
      />

      <div className="p-6 space-y-6 flex-1">
        {/* Export Action Card (Figma dash_row2_4.png) */}
        <Card className="bg-gradient-to-r from-navy-900 to-navy-850 border-brand-500/20">
          <CardContent className="p-6 flex flex-col md:flex-row items-start md:items-center justify-between gap-4">
            <div className="space-y-1">
              <div className="flex items-center gap-2">
                <ShieldCheck className="w-5 h-5 text-brand-400" />
                <h3 className="text-base font-bold text-white">Export Audit Evidence Package</h3>
              </div>
              <p className="text-xs text-slate-400">
                Generate formal compliance documentation with verified HTTP evidence and CVSS metrics.
              </p>
            </div>

            <div className="flex items-center gap-2.5 flex-wrap">
              <Button
                variant="outline"
                size="sm"
                onClick={handleDownloadCsv}
                isLoading={downloadingFormat === "csv"}
                className="gap-1.5"
              >
                <FileSpreadsheet className="w-4 h-4 text-emerald-400" />
                <span>Export CSV</span>
              </Button>

              <Button
                variant="outline"
                size="sm"
                onClick={handleDownloadJson}
                isLoading={downloadingFormat === "json"}
                className="gap-1.5"
              >
                <FileCode className="w-4 h-4 text-blue-400" />
                <span>Export JSON</span>
              </Button>

              <Button
                variant="primary"
                size="sm"
                onClick={handlePrintPdf}
                className="gap-1.5"
              >
                <Printer className="w-4 h-4" />
                <span>Print / Save PDF</span>
              </Button>
            </div>
          </CardContent>
        </Card>

        {/* Framework Cards */}
        <div className="space-y-6">
          {frameworks.map((framework) => (
            <Card key={framework.id}>
              <CardHeader className="flex items-center justify-between">
                <div>
                  <CardTitle>{framework.name}</CardTitle>
                  <p className="text-xs text-slate-400 mt-0.5">{framework.description}</p>
                </div>
                <div className="flex items-center gap-3">
                  <span className="text-xs text-slate-400">
                    Passing {framework.passingControls}/{framework.totalControls} Controls
                  </span>
                  <div className="text-lg font-bold text-emerald-400 bg-emerald-500/10 px-3 py-1 rounded-lg border border-emerald-500/20">
                    {framework.complianceScore}%
                  </div>
                </div>
              </CardHeader>
              <CardContent className="p-0 overflow-x-auto">
                <table className="w-full text-left text-xs text-slate-300">
                  <thead className="bg-navy-950 text-slate-400 border-b border-navy-800 uppercase tracking-wider text-[10px]">
                    <tr>
                      <th className="py-3 px-5">Control ID</th>
                      <th className="py-3 px-5">Requirement &amp; Control Name</th>
                      <th className="py-3 px-5">Audit Status</th>
                      <th className="py-3 px-5">Evidence Details</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-navy-800">
                    {framework.controls.map((ctrl) => (
                      <tr key={ctrl.id} className="hover:bg-navy-850/50 transition-colors">
                        <td className="py-3 px-5 font-mono text-slate-400 font-semibold">
                          {ctrl.id}
                        </td>
                        <td className="py-3 px-5 font-medium text-white">
                          {ctrl.name}
                        </td>
                        <td className="py-3 px-5">
                          <Badge
                            variant={
                              ctrl.status === "PASS"
                                ? "success"
                                : ctrl.status === "WARN"
                                ? "warning"
                                : "CRITICAL"
                            }
                          >
                            {ctrl.status}
                          </Badge>
                        </td>
                        <td className="py-3 px-5 text-slate-400 font-mono text-[11px]">
                          {ctrl.note}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </CardContent>
            </Card>
          ))}
        </div>
      </div>
    </div>
  );
}
