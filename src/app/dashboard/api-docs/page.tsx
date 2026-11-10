"use client";

import React, { useState } from "react";
import {
  Terminal,
  Download,
  Copy,
  Check,
  Search,
  ExternalLink,
  Shield,
  Layers,
  Code2,
  Zap,
  Radio,
  FileText,
  Activity,
  ChevronRight,
  ChevronDown,
} from "lucide-react";
import { TopHeader } from "@/components/layout/TopHeader";
import { Card, CardContent } from "@/components/ui/Card";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";

interface ApiEndpoint {
  method: "GET" | "POST" | "DELETE" | "PUT";
  path: string;
  tag: "System" | "Attack Surface Management" | "DAST Scanner" | "SAST & Code Quality" | "Traffic & Reliability" | "Compliance & Reports" | "DevSecOps CI/CD" | "Remediation";
  summary: string;
  description: string;
  params?: string;
  requestBody?: string;
  curlExample: string;
}

const endpoints: ApiEndpoint[] = [
  {
    method: "GET",
    path: "/api/health",
    tag: "System",
    summary: "System Health & Engine Telemetry",
    description: "Returns health status, database latency (WAL mode), active engines, and process memory stats.",
    curlExample: "curl -s https://veydris.onrender.com/api/health",
  },
  {
    method: "GET",
    path: "/api/events",
    tag: "System",
    summary: "Real-Time System Event Bus (SSE)",
    description: "Server-Sent Events broadcast stream for live scan logs, security alerts, and system state.",
    curlExample: "curl -N https://veydris.onrender.com/api/events",
  },
  {
    method: "GET",
    path: "/api/targets",
    tag: "Attack Surface Management",
    summary: "List Monitored Targets",
    description: "Retrieves all perimeter targets with calculated security scores, letter grades, and finding counts.",
    curlExample: "curl -s https://veydris.onrender.com/api/targets",
  },
  {
    method: "POST",
    path: "/api/targets",
    tag: "Attack Surface Management",
    summary: "Register Attack Surface Target",
    description: "Adds a host, web application, or API to continuous monitoring.",
    requestBody: JSON.stringify({ name: "Core API", url: "https://api.example.com", environment: "PRODUCTION" }, null, 2),
    curlExample: `curl -X POST https://veydris.onrender.com/api/targets \\\n  -H "Content-Type: application/json" \\\n  -d '{"name":"Core API","url":"https://api.example.com","environment":"PRODUCTION"}'`,
  },
  {
    method: "GET",
    path: "/api/scans",
    tag: "DAST Scanner",
    summary: "List Active & Historical Scans",
    description: "Retrieves scan execution records, status (COMPLETED, RUNNING, FAILED), and total findings.",
    curlExample: "curl -s https://veydris.onrender.com/api/scans",
  },
  {
    method: "POST",
    path: "/api/scans",
    tag: "DAST Scanner",
    summary: "Trigger Autonomous DAST Scan",
    description: "Dispatches the crawler spider, Nuclei YAML engine, OWASP probes, and TLS certificate inspector.",
    requestBody: JSON.stringify({ targetId: "target-uuid", profile: "OWASP_TOP_10" }, null, 2),
    curlExample: `curl -X POST https://veydris.onrender.com/api/scans \\\n  -H "Content-Type: application/json" \\\n  -d '{"targetId":"TARGET_ID","profile":"OWASP_TOP_10"}'`,
  },
  {
    method: "POST",
    path: "/api/code-analysis",
    tag: "SAST & Code Quality",
    summary: "AST-Based SAST Code Analysis",
    description: "Traverses TypeScript Compiler AST (ts.createSourceFile) to identify XSS sinks, SQL concatenations, and eval injections.",
    requestBody: JSON.stringify({ code: "const html = userInput; document.body.innerHTML = html;", fileName: "render.ts" }, null, 2),
    curlExample: `curl -X POST https://veydris.onrender.com/api/code-analysis \\\n  -H "Content-Type: application/json" \\\n  -d '{"code":"document.body.innerHTML = userInput;","fileName":"render.ts"}'`,
  },
  {
    method: "POST",
    path: "/api/stress-test",
    tag: "Traffic & Reliability",
    summary: "Multi-Threaded Concurrency Simulation",
    description: "Spawns worker threads to simulate high-concurrency traffic and compute P50, P90, P95, and P99 percentiles.",
    requestBody: JSON.stringify({ targetUrl: "https://api.example.com/health", concurrency: 50, durationSec: 5 }, null, 2),
    curlExample: `curl -X POST https://veydris.onrender.com/api/stress-test \\\n  -H "Content-Type: application/json" \\\n  -d '{"targetUrl":"https://api.example.com/health","concurrency":50,"durationSec":5}'`,
  },
  {
    method: "GET",
    path: "/api/reports",
    tag: "Compliance & Reports",
    summary: "Export Executive & Compliance Reports",
    description: "Streams reports in JSON, CSV, standalone printable HTML dossier, or OASIS SARIF v2.1.0.",
    params: "?format=sarif|html|csv|json&targetId=ALL",
    curlExample: "curl -s 'https://veydris.onrender.com/api/reports?format=sarif' -o veydris-findings.sarif",
  },
  {
    method: "POST",
    path: "/api/github/pr-check",
    tag: "DevSecOps CI/CD",
    summary: "GitHub PR SAST Review Webhook",
    description: "Validates code changes in pull requests and returns formatted Markdown review tables.",
    curlExample: `curl -X POST https://veydris.onrender.com/api/github/pr-check \\\n  -H "Content-Type: application/json" \\\n  -d '{"prNumber":42,"files":[{"filename":"app.ts","content":"eval(req.body);"}]}'`,
  },
  {
    method: "POST",
    path: "/api/remediation/hotfix",
    tag: "Remediation",
    summary: "Generate Unified Git Hotfix Patch",
    description: "Generates .patch diffs and hotfix branch metadata for discovered vulnerabilities.",
    requestBody: JSON.stringify({ vulnerabilityId: "vuln-uuid" }, null, 2),
    curlExample: `curl -X POST https://veydris.onrender.com/api/remediation/hotfix \\\n  -H "Content-Type: application/json" \\\n  -d '{"vulnerabilityId":"VULN_ID"}'`,
  },
];

export default function ApiDocsPage() {
  const [search, setSearch] = useState("");
  const [selectedTag, setSelectedTag] = useState<string>("All");
  const [expandedIndex, setExpandedIndex] = useState<number | null>(0);
  const [copiedIndex, setCopiedIndex] = useState<number | null>(null);

  const tags = ["All", "System", "Attack Surface Management", "DAST Scanner", "SAST & Code Quality", "Traffic & Reliability", "Compliance & Reports", "DevSecOps CI/CD", "Remediation"];

  const filtered = endpoints.filter((ep) => {
    const matchesTag = selectedTag === "All" || ep.tag === selectedTag;
    const matchesSearch =
      ep.path.toLowerCase().includes(search.toLowerCase()) ||
      ep.summary.toLowerCase().includes(search.toLowerCase()) ||
      ep.description.toLowerCase().includes(search.toLowerCase());
    return matchesTag && matchesSearch;
  });

  const handleCopy = (text: string, index: number) => {
    navigator.clipboard.writeText(text);
    setCopiedIndex(index);
    setTimeout(() => setCopiedIndex(null), 2000);
  };

  const handleDownloadSpec = () => {
    window.open("/api/docs", "_blank");
  };

  return (
    <div className="flex flex-col min-h-screen">
      <TopHeader
        title="REST API & OpenAPI Specification"
        description="Interactive developer portal, automated webhook integrations, and OASIS schema endpoints"
      />

      <div className="p-6 space-y-6 flex-1">
        {/* Banner with OpenAPI download */}
        <Card className="border-brand-500/30 bg-gradient-to-r from-navy-900 via-navy-900 to-indigo-950/40">
          <CardContent className="p-6">
            <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-4">
              <div className="space-y-1.5">
                <div className="flex items-center gap-2">
                  <Badge variant="neutral" className="text-brand-400 border-brand-500/30 bg-brand-500/10 font-mono text-[10px]">
                    OpenAPI 3.0.3
                  </Badge>
                  <span className="text-xs text-slate-500">&bull;</span>
                  <span className="text-xs text-slate-400 font-mono">RESTful Endpoints</span>
                </div>
                <h2 className="text-lg font-bold text-white tracking-tight">
                  Programmatic DevSecOps &amp; ASM Automation
                </h2>
                <p className="text-xs text-slate-300 max-w-2xl leading-relaxed">
                  Integrate Veydris into CI/CD pipelines (GitHub Actions, GitLab CI), export findings into GitHub Advanced Security (SARIF), and trigger real-time DAST scans programmatically.
                </p>
              </div>

              <div className="flex items-center gap-2.5">
                <Button
                  variant="primary"
                  size="sm"
                  onClick={handleDownloadSpec}
                  className="gap-1.5 text-xs shadow-lg shadow-brand-500/20"
                >
                  <Download className="w-4 h-4" />
                  <span>OpenAPI Spec (JSON)</span>
                </Button>
              </div>
            </div>
          </CardContent>
        </Card>

        {/* Filter & Search Bar */}
        <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3">
          <div className="flex items-center gap-1.5 overflow-x-auto pb-1 sm:pb-0 scrollbar-none">
            {tags.map((t) => (
              <button
                key={t}
                onClick={() => setSelectedTag(t)}
                className={`px-3 py-1.5 rounded-lg text-xs font-medium whitespace-nowrap transition-colors ${
                  selectedTag === t
                    ? "bg-brand-500 text-white shadow-md shadow-brand-500/20"
                    : "bg-navy-900 text-slate-400 hover:text-white border border-navy-800"
                }`}
              >
                {t}
              </button>
            ))}
          </div>

          <div className="relative min-w-[240px]">
            <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-slate-500" />
            <input
              type="text"
              placeholder="Search endpoints..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="w-full pl-9 pr-3 py-1.5 rounded-lg bg-navy-950 border border-navy-800 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-brand-500 transition-colors"
            />
          </div>
        </div>

        {/* Endpoints Accordion List */}
        <div className="space-y-3">
          {filtered.length === 0 ? (
            <div className="text-center py-12 text-slate-500 text-sm">
              No endpoints matching your search criteria.
            </div>
          ) : (
            filtered.map((ep, idx) => {
              const isExpanded = expandedIndex === idx;
              const isPost = ep.method === "POST";
              const isGet = ep.method === "GET";

              return (
                <Card
                  key={`${ep.method}-${ep.path}`}
                  className="border-navy-800 hover:border-navy-700 transition-colors overflow-hidden"
                >
                  <button
                    onClick={() => setExpandedIndex(isExpanded ? null : idx)}
                    className="w-full p-4 flex items-center justify-between text-left gap-4 bg-navy-900/40 hover:bg-navy-900/80 transition-colors"
                  >
                    <div className="flex items-center gap-3 flex-wrap">
                      <span
                        className={`px-2.5 py-1 rounded text-[11px] font-mono font-bold tracking-wide ${
                          isGet
                            ? "bg-emerald-500/10 text-emerald-400 border border-emerald-500/20"
                            : isPost
                            ? "bg-blue-500/10 text-blue-400 border border-blue-500/20"
                            : "bg-amber-500/10 text-amber-400 border border-amber-500/20"
                        }`}
                      >
                        {ep.method}
                      </span>
                      <span className="font-mono text-xs font-semibold text-slate-200">
                        {ep.path}
                      </span>
                      <span className="text-xs text-slate-400 hidden sm:inline">&bull;</span>
                      <span className="text-xs text-slate-400 hidden sm:inline">{ep.summary}</span>
                    </div>

                    <div className="flex items-center gap-2">
                      <Badge variant="neutral" className="text-[10px] text-slate-400 border-navy-700 hidden md:inline">
                        {ep.tag}
                      </Badge>
                      {isExpanded ? (
                        <ChevronDown className="w-4 h-4 text-slate-400" />
                      ) : (
                        <ChevronRight className="w-4 h-4 text-slate-400" />
                      )}
                    </div>
                  </button>

                  {isExpanded && (
                    <CardContent className="p-4 border-t border-navy-800/60 bg-navy-950/40 space-y-4">
                      <p className="text-xs text-slate-300 leading-relaxed">{ep.description}</p>

                      {ep.params && (
                        <div>
                          <div className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider mb-1">
                            Query Parameters
                          </div>
                          <code className="text-xs font-mono text-brand-400 bg-navy-900 px-2 py-1 rounded border border-navy-800 inline-block">
                            {ep.params}
                          </code>
                        </div>
                      )}

                      {ep.requestBody && (
                        <div>
                          <div className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider mb-1">
                            Example Request Body (JSON)
                          </div>
                          <pre className="text-xs font-mono text-slate-300 bg-navy-950 p-3 rounded-lg border border-navy-800 overflow-x-auto">
                            {ep.requestBody}
                          </pre>
                        </div>
                      )}

                      <div>
                        <div className="flex items-center justify-between mb-1.5">
                          <span className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider flex items-center gap-1.5">
                            <Terminal className="w-3.5 h-3.5 text-brand-400" />
                            Live cURL Snippet
                          </span>
                          <button
                            onClick={() => handleCopy(ep.curlExample, idx)}
                            className="flex items-center gap-1 text-[11px] text-brand-400 hover:text-brand-300 transition-colors"
                          >
                            {copiedIndex === idx ? (
                              <>
                                <Check className="w-3.5 h-3.5 text-emerald-400" />
                                <span className="text-emerald-400">Copied!</span>
                              </>
                            ) : (
                              <>
                                <Copy className="w-3.5 h-3.5" />
                                <span>Copy cURL</span>
                              </>
                            )}
                          </button>
                        </div>
                        <pre className="text-xs font-mono text-emerald-400 bg-navy-950 p-3 rounded-lg border border-navy-800 overflow-x-auto">
                          {ep.curlExample}
                        </pre>
                      </div>
                    </CardContent>
                  )}
                </Card>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}
