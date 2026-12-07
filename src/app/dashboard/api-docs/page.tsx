"use client";

import React, { useState, useRef, useEffect } from "react";
import {
  Terminal,
  Download,
  Copy,
  Check,
  Search,
  ChevronRight,
  ChevronDown,
} from "lucide-react";
import { TopHeader } from "@/components/layout/TopHeader";
import { Card, CardContent } from "@/components/ui/Card";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { BRAND } from "@/config/brand";
import { APP_META } from "@/constants";
import { copyTextToClipboard } from "@/lib/utils";

interface ApiEndpoint {
  method: "GET" | "POST" | "DELETE" | "PUT";
  path: string;
  tag: "System" | "Attack Surface Management" | "DAST Scanner" | "SAST & Code Quality" | "Supply Chain & SBOM" | "Traffic & Reliability" | "Compliance & Reports" | "DevSecOps CI/CD" | "Remediation";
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
    curlExample: `curl -s ${BRAND.productionUrl}/api/health`,
  },
  {
    method: "GET",
    path: "/api/badge",
    tag: "System",
    summary: "Live SVG Security Posture Badge",
    description: "Returns a public Shields.io-style SVG badge reflecting live fleet or ?targetId= posture grade, score, and DEFCON tier for GitHub READMEs.",
    curlExample: `curl -s "${BRAND.productionUrl}/api/badge?label=${BRAND.name}"`,
  },
  {
    method: "GET",
    path: "/api/events",
    tag: "System",
    summary: "Real-Time System Event Bus (SSE)",
    description: "Server-Sent Events broadcast stream for live scan logs, security alerts, and system state.",
    curlExample: `curl -N -H "Authorization: Bearer <API_KEY>" ${BRAND.productionUrl}/api/events`,
  },
  {
    method: "GET",
    path: "/api/targets",
    tag: "Attack Surface Management",
    summary: "List Monitored Targets",
    description: "Retrieves all perimeter targets with calculated security scores, letter grades, and finding counts.",
    curlExample: `curl -s -H "Authorization: Bearer <API_KEY>" ${BRAND.productionUrl}/api/targets`,
  },
  {
    method: "POST",
    path: "/api/targets",
    tag: "Attack Surface Management",
    summary: "Register Attack Surface Target",
    description: "Adds a host, web application, or API to continuous monitoring.",
    requestBody: JSON.stringify({ name: "Core API", url: BRAND.productionUrl, environment: "PRODUCTION" }, null, 2),
    curlExample: `curl -X POST ${BRAND.productionUrl}/api/targets \\\n  -H "Authorization: Bearer <API_KEY>" \\\n  -H "Content-Type: application/json" \\\n  -d '{"name":"Core API","url":"${BRAND.productionUrl}","environment":"PRODUCTION"}'`,
  },
  {
    method: "GET",
    path: "/api/scans",
    tag: "DAST Scanner",
    summary: "List Active & Historical Scans",
    description: "Retrieves scan execution records, status (COMPLETED, RUNNING, FAILED), and total findings.",
    curlExample: `curl -s -H "Authorization: Bearer <API_KEY>" ${BRAND.productionUrl}/api/scans`,
  },
  {
    method: "POST",
    path: "/api/scans",
    tag: "DAST Scanner",
    summary: "Trigger Autonomous DAST Scan",
    description: "Queues an autonomous scan (202 Accepted) or pass ?wait=true for synchronous findings and securityScore in the HTTP response.",
    params: "?wait=true (optional synchronous execution)",
    requestBody: JSON.stringify({ targetId: "target-uuid", profile: "OWASP_TOP_10" }, null, 2),
    curlExample: `curl -X POST '${BRAND.productionUrl}/api/scans?wait=true' \\\n  -H "Authorization: Bearer <API_KEY>" \\\n  -H "Content-Type: application/json" \\\n  -d '{"targetId":"TARGET_ID","profile":"OWASP_TOP_10"}'`,
  },
  {
    method: "POST",
    path: "/api/code-analysis",
    tag: "SAST & Code Quality",
    summary: "AST SAST, Secret & Dockerfile Analysis",
    description: "Traverses TypeScript Compiler AST, detects hardcoded CWE-798 secrets, and audits Dockerfiles against CIS Benchmark.",
    requestBody: JSON.stringify({ code: "const html = userInput; document.body.innerHTML = html;", fileName: "render.ts" }, null, 2),
    curlExample: `curl -X POST ${BRAND.productionUrl}/api/code-analysis \\\n  -H "Authorization: Bearer <API_KEY>" \\\n  -H "Content-Type: application/json" \\\n  -d '{"code":"document.body.innerHTML = userInput;","fileName":"render.ts"}'`,
  },
  {
    method: "GET",
    path: "/api/supply-chain",
    tag: "Supply Chain & SBOM",
    summary: "Workspace SBOM & OWASP A06 Audit",
    description: "Audits workspace dependencies against offline CVE advisories + CISA KEV + optional OSV.dev, and exports CycloneDX v1.5 JSON.",
    params: "?format=cyclonedx&liveOsv=true",
    curlExample: `curl -s -H "Authorization: Bearer <API_KEY>" '${BRAND.productionUrl}/api/supply-chain?format=cyclonedx' -o sbom.cdx.json`,
  },
  {
    method: "POST",
    path: "/api/supply-chain",
    tag: "Supply Chain & SBOM",
    summary: "Polyglot SBOM Audit (npm / PyPI / Go)",
    description: "Audits package.json, requirements.txt, or go.mod manifests with CISA KEV tagging and optional target backlog promotion.",
    requestBody: JSON.stringify({ ecosystem: "pypi", rawManifestText: "PyYAML==5.3.1\nurllib3==1.26.15" }, null, 2),
    curlExample: `curl -X POST ${BRAND.productionUrl}/api/supply-chain \\\n  -H "Authorization: Bearer <API_KEY>" \\\n  -H "Content-Type: application/json" \\\n  -d '{"ecosystem":"pypi","rawManifestText":"PyYAML==5.3.1"}'`,
  },
  {
    method: "POST",
    path: "/api/stress-test",
    tag: "Traffic & Reliability",
    summary: "Cyber Attack & Threat Simulation (BAS)",
    description: "Executes SQLi, XSS, Brute Force, Port Recon, and L7 DDoS probes with WAF defense scorecards and P50-P99 latency metrics.",
    requestBody: JSON.stringify({ targetUrl: `${BRAND.productionUrl}/api/health`, concurrency: 25, durationSec: 5 }, null, 2),
    curlExample: `curl -X POST ${BRAND.productionUrl}/api/stress-test \\\n  -H "Authorization: Bearer <API_KEY>" \\\n  -H "Content-Type: application/json" \\\n  -d '{"targetUrl":"${BRAND.productionUrl}/api/health","concurrency":25,"durationSec":5}'`,
  },
  {
    method: "GET",
    path: "/api/reports",
    tag: "Compliance & Reports",
    summary: "Export Executive & Compliance Reports",
    description: "Streams reports in JSON, CSV, standalone printable HTML dossier, or OASIS SARIF v2.1.0.",
    params: "?format=sarif|html|csv|json&targetId=ALL",
    curlExample: `curl -s -H "Authorization: Bearer <API_KEY>" '${BRAND.productionUrl}/api/reports?format=sarif' -o veydris-findings.sarif`,
  },
  {
    method: "POST",
    path: "/api/github/pr-check",
    tag: "DevSecOps CI/CD",
    summary: "GitHub PR SAST & Secret Review Webhook",
    description: "Validates code changes in pull requests (AST + CWE-798 secrets) and returns formatted Markdown review tables.",
    requestBody: JSON.stringify({ pullRequest: 42, files: [{ filename: "app.ts", content: "eval(req.body);" }] }, null, 2),
    curlExample: `curl -X POST ${BRAND.productionUrl}/api/github/pr-check \\\n  -H "Authorization: Bearer <API_KEY>" \\\n  -H "Content-Type: application/json" \\\n  -d '{"pullRequest":42,"files":[{"filename":"app.ts","content":"eval(req.body);"}]}'`,
  },
  {
    method: "POST",
    path: "/api/remediation/hotfix",
    tag: "Remediation",
    summary: "Generate Unified Git Hotfix Patch",
    description: "Generates .patch diffs and hotfix branch metadata from vulnerability remediation snippets.",
    requestBody: JSON.stringify({
      vulnTitle: "DOM XSS via innerHTML",
      cweId: "CWE-79",
      filePath: "src/render.ts",
      originalSnippet: "el.innerHTML = userInput;",
      remediationSnippet: "el.textContent = userInput;",
      repo: "owner/repo",
    }, null, 2),
    curlExample: `curl -X POST ${BRAND.productionUrl}/api/remediation/hotfix \\\n  -H "Authorization: Bearer <API_KEY>" \\\n  -H "Content-Type: application/json" \\\n  -d '{"vulnTitle":"DOM XSS","cweId":"CWE-79","filePath":"src/render.ts","originalSnippet":"el.innerHTML = userInput;","remediationSnippet":"el.textContent = userInput;"}'`,
  },
  {
    method: "POST",
    path: "/api/remediation/waf",
    tag: "Remediation",
    summary: "Generate Virtual Patch (WAF Rules)",
    description: "Synthesizes Nginx, ModSecurity (OWASP CRS), and Cloudflare WAF rules from a finding or targetId.",
    requestBody: JSON.stringify({ targetId: "target-uuid", format: "nginx", download: true }, null, 2),
    curlExample: `curl -X POST ${BRAND.productionUrl}/api/remediation/waf \\\n  -H "Authorization: Bearer <API_KEY>" \\\n  -H "Content-Type: application/json" \\\n  -d '{"targetId":"TARGET_ID","format":"nginx","download":true}' -o veydris-waf.conf`,
  },
];

function getHttpMethodBadgeClasses(method: string): string {
  if (method === "GET") {
    return "bg-emerald-500/10 text-emerald-400 border border-emerald-500/20";
  }
  if (method === "POST") {
    return "bg-blue-500/10 text-blue-400 border border-blue-500/20";
  }
  return "bg-amber-500/10 text-amber-400 border border-amber-500/20";
}

export default function ApiDocsPage() {
  const [search, setSearch] = useState("");
  const [selectedTag, setSelectedTag] = useState<string>("All");
  const [expandedKey, setExpandedKey] = useState<string | null>(
    endpoints[0] ? `${endpoints[0].method}-${endpoints[0].path}` : null
  );
  const [copiedIndex, setCopiedIndex] = useState<number | null>(null);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
    };
  }, []);

  const tags = ["All", "System", "Attack Surface Management", "DAST Scanner", "SAST & Code Quality", "Supply Chain & SBOM", "Traffic & Reliability", "Compliance & Reports", "DevSecOps CI/CD", "Remediation"];

  const filtered = endpoints.filter((ep) => {
    const matchesTag = selectedTag === "All" || ep.tag === selectedTag;
    const matchesSearch =
      ep.path.toLowerCase().includes(search.toLowerCase()) ||
      ep.summary.toLowerCase().includes(search.toLowerCase()) ||
      ep.description.toLowerCase().includes(search.toLowerCase());
    return matchesTag && matchesSearch;
  });

  const handleCopy = async (text: string, index: number) => {
    const ok = await copyTextToClipboard(text);
    if (!ok) return;
    setCopiedIndex(index);
    if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
    copyTimerRef.current = setTimeout(() => setCopiedIndex(null), 2000);
  };

  const handleDownloadSpec = () => {
    window.open("/api/docs", "_blank", "noopener,noreferrer");
  };

  return (
    <div className="flex flex-col min-h-screen">
      <TopHeader
        title="REST API & OpenAPI Specification"
        description="Interactive developer portal, automated webhook integrations, and OASIS schema endpoints"
      />

      <div className="p-4 sm:p-6 space-y-6 flex-1">
        {/* Banner with OpenAPI download */}
        <Card className="border-brand-500/30 bg-gradient-to-r from-navy-900 via-navy-900 to-indigo-950/40">
          <CardContent className="p-6">
            <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-4">
              <div className="space-y-1.5">
                <div className="flex items-center gap-2">
                  <Badge variant="neutral" className="text-brand-400 border-brand-500/30 bg-brand-500/10 font-mono text-[10px]">
                    OpenAPI {APP_META.apiSpecVersion}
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
                type="button"
                onClick={() => setSelectedTag(t)}
                className={`min-h-[44px] sm:min-h-0 px-3 py-1.5 rounded-lg text-xs font-medium whitespace-nowrap transition-colors ${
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
              aria-label="Search API endpoints"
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
              const epKey = `${ep.method}-${ep.path}`;
              const isExpanded = expandedKey === epKey;

              return (
                <Card
                  key={epKey}
                  className="border-navy-800 hover:border-navy-700 transition-colors overflow-hidden"
                >
                  <button
                    type="button"
                    aria-expanded={isExpanded}
                    onClick={() => setExpandedKey(isExpanded ? null : epKey)}
                    className="w-full p-4 min-h-[44px] flex items-center justify-between text-left gap-4 bg-navy-900/40 hover:bg-navy-900/80 transition-colors"
                  >
                    <div className="flex items-center gap-3 flex-wrap min-w-0">
                      <span
                        className={`px-2.5 py-1 rounded text-[11px] font-mono font-bold tracking-wide ${getHttpMethodBadgeClasses(ep.method)}`}
                      >
                        {ep.method}
                      </span>
                      <div className="min-w-0">
                        <span className="font-mono text-xs font-semibold text-slate-200 break-all">
                          {ep.path}
                        </span>
                        <span className="text-xs text-slate-400 block sm:inline sm:ml-2">{ep.summary}</span>
                      </div>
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
                            type="button"
                            onClick={() => handleCopy(ep.curlExample, idx)}
                            className="min-h-[44px] sm:min-h-0 px-2 flex items-center gap-1 text-[11px] text-brand-400 hover:text-brand-300 transition-colors"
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
