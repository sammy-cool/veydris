"use client";

import React, { useState, useRef, useEffect, useMemo } from "react";
import {
  Terminal,
  Download,
  Copy,
  Check,
  Search,
  ChevronRight,
  ChevronDown,
  ShieldCheck,
  AlertCircle,
} from "lucide-react";
import { TopHeader } from "@/components/layout/TopHeader";
import { Card, CardContent } from "@/components/ui/Card";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { APP_META, PERIMETER_CONSTANTS } from "@/constants";
import { copyTextToClipboard } from "@/lib/utils";

interface OpenApiOperation {
  summary?: string;
  description?: string;
  tags?: string[];
  security?: Array<Record<string, string[]>>;
  parameters?: Array<{ name: string; in: string; description?: string }>;
  requestBody?: {
    content?: {
      "application/json"?: {
        schema?: {
          properties?: Record<string, { type?: string; example?: unknown; default?: unknown }>;
        };
      };
    };
  };
}

interface ApiEndpointItem {
  method: string;
  path: string;
  tag: string;
  summary: string;
  description: string;
  params?: string;
  requestBody?: string;
  curlExample: string;
}

const HTTP_METHOD_ORDER = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"];

function getHttpMethodBadgeClasses(method: string): string {
  if (method === "GET") return "bg-emerald-500/10 text-emerald-400 border border-emerald-500/20";
  if (method === "POST") return "bg-blue-500/10 text-blue-400 border border-blue-500/20";
  if (method === "DELETE") return "bg-red-500/10 text-red-400 border border-red-500/20";
  return "bg-amber-500/10 text-amber-400 border border-amber-500/20";
}

function buildExampleBody(op: OpenApiOperation): string | undefined {
  const props = op.requestBody?.content?.["application/json"]?.schema?.properties;
  if (!props || Object.keys(props).length === 0) return undefined;
  const sample: Record<string, unknown> = {};
  for (const [k, schema] of Object.entries(props)) {
    if (schema.example !== undefined) sample[k] = schema.example;
    else if (schema.default !== undefined) sample[k] = schema.default;
    else if (schema.type === "integer") sample[k] = 10;
    else if (schema.type === "boolean") sample[k] = false;
    else sample[k] = `<${k}>`;
  }
  return JSON.stringify(sample, null, 2);
}

function exampleCredentials(routePath: string, op: OpenApiOperation) {
  if (op.security?.length && op.security.every(scheme => "cookieAuth" in scheme)) {
    return " --cookie session-cookies.txt";
  }
  const isPublic = PERIMETER_CONSTANTS.PUBLIC_API_PREFIXES.some(prefix => routePath === prefix);
  return isPublic ? "" : ' -H "Authorization: Bearer <API_KEY>"';
}

function parseOpenApiPaths(
  paths: Record<string, Record<string, OpenApiOperation>>
): ApiEndpointItem[] {
  const items: ApiEndpointItem[] = [];

  for (const [routePath, methods] of Object.entries(paths)) {
    for (const methodKey of Object.keys(methods).sort(
      (a, b) => HTTP_METHOD_ORDER.indexOf(a.toUpperCase()) - HTTP_METHOD_ORDER.indexOf(b.toUpperCase())
    )) {
      const upperMethod = methodKey.toUpperCase();
      if (!HTTP_METHOD_ORDER.includes(upperMethod)) continue;
      const op = methods[methodKey];
      const params = op.parameters?.map((p) => `?${p.name} (${p.description || p.in})`).join(" | ");
      const requestBody = buildExampleBody(op);
      const authHeader = exampleCredentials(routePath, op);
      const bodyPart = requestBody ? ` -H "Content-Type: application/json" -d '${requestBody.replace(/\n\s*/g, " ")}'` : "";

      items.push({
        method: upperMethod,
        path: routePath,
        tag: op.tags?.[0] || "System",
        summary: op.summary || routePath,
        description: op.description || "",
        params: params || undefined,
        requestBody,
        curlExample: `curl ${upperMethod === "HEAD" ? "--head" : "-X " + upperMethod} "${window.location.origin}${routePath}"${authHeader}${bodyPart}`,
      });
    }
  }
  return items;
}

export default function ApiDocsPage() {
  const [endpoints, setEndpoints] = useState<ApiEndpointItem[]>([]);
  const [specVersion, setSpecVersion] = useState(APP_META.apiSpecVersion);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [selectedTag, setSelectedTag] = useState<string>("All");
  const [expandedKey, setExpandedKey] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    fetch("/api/docs", { signal: controller.signal })
      .then(async (res) => {
        const data = await res.json().catch(() => null);
        if (controller.signal.aborted) return;
        if (!res.ok) {
          throw new Error(data?.error || `HTTP ${res.status}`);
        }
        const paths = data?.paths;
        if (!paths || typeof paths !== "object" || Array.isArray(paths)) {
          throw new Error("Invalid OpenAPI paths.");
        }
        const parsed = parseOpenApiPaths(paths);
        setSpecVersion(data.openapi || APP_META.apiSpecVersion);
        setEndpoints(parsed);
        if (parsed[0]) {
          setExpandedKey(`${parsed[0].method}-${parsed[0].path}`);
        }
        setError(null);
      })
      .catch((err) => {
        if (controller.signal.aborted) return;
        setError(err instanceof Error ? err.message : "Failed to load OpenAPI schema");
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });

    return () => {
      controller.abort();
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
    };
  }, []);

  const tags = useMemo(
    () => ["All", ...Array.from(new Set(endpoints.map((ep) => ep.tag)))],
    [endpoints]
  );

  const filtered = useMemo(() => {
    const q = search.toLowerCase();
    return endpoints.filter((ep) => {
      const matchesTag = selectedTag === "All" || ep.tag === selectedTag;
      const matchesSearch =
        !q ||
        ep.path.toLowerCase().includes(q) ||
        ep.summary.toLowerCase().includes(q) ||
        ep.description.toLowerCase().includes(q);
      return matchesTag && matchesSearch;
    });
  }, [endpoints, selectedTag, search]);

  const handleCopy = async (text: string, epKey: string) => {
    const ok = await copyTextToClipboard(text);
    if (!ok) return;
    setCopiedKey(epKey);
    if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
    copyTimerRef.current = setTimeout(() => setCopiedKey(null), 2000);
  };

  return (
    <div className="flex flex-col min-h-screen">
      <TopHeader workflow="api-docs"
        title="REST API & OpenAPI Specification"
        description="Explore documented operations, parameters and access requirements"
        glossaryKey="devsecops"
      />

      <div className="p-4 sm:p-6 space-y-6 flex-1 min-w-0">
        <Card className="border-brand-500/30 bg-gradient-to-r from-navy-900 via-navy-900 to-indigo-950/40">
          <CardContent className="p-6">
            <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-4">
              <div className="space-y-1.5 min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge variant="neutral" className="text-brand-400 border-brand-500/30 bg-brand-500/10 font-mono text-[10px]">
                    OpenAPI {specVersion}
                  </Badge>
                  {!loading && !error && (
                    <>
                      <span className="text-xs text-slate-500">&bull;</span>
                      <span className="text-xs text-slate-400 font-mono flex items-center gap-1">
                        <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
                        {endpoints.length} documented operations
                      </span>
                    </>
                  )}
                </div>
                <h2 className="text-lg font-bold text-white tracking-tight">
                  Programmatic DevSecOps &amp; ASM Automation
                </h2>
                <p className="text-xs text-slate-300 max-w-2xl leading-relaxed">
                  Check each operation’s requirements before integrating it. Live network scans and outbound webhook delivery are paused.
                </p>
              </div>

              <div className="flex items-center gap-2.5 shrink-0">
                <Button
                  variant="primary"
                  size="sm"
                  onClick={() => window.open("/api/docs", "_blank", "noopener,noreferrer")}
                  className="gap-1.5 text-xs shadow-lg shadow-brand-500/20"
                >
                  <Download className="w-4 h-4" />
                  <span>OpenAPI Spec (JSON)</span>
                </Button>
              </div>
            </div>
          </CardContent>
        </Card>

        {error && (
          <div role="alert" className="rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-xs text-red-200 flex items-center gap-2">
            <AlertCircle className="w-4 h-4 text-red-400 shrink-0" />
            <span>Failed to load live OpenAPI specification: {error}</span>
          </div>
        )}

        <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3">
          <div className="flex items-center gap-1.5 overflow-x-auto pb-1 sm:pb-0 scrollbar-none">
            {tags.map((t) => (
              <button
                key={t}
                type="button"
                aria-pressed={selectedTag === t}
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

          <div className="relative min-w-0 sm:min-w-[240px]">
            <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-slate-500" />
            <input
              type="text"
              aria-label="Search API endpoints"
              placeholder="Search endpoints..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="w-full min-h-[44px] sm:min-h-0 pl-9 pr-3 py-1.5 rounded-lg bg-navy-950 border border-navy-800 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-brand-500 transition-colors"
            />
          </div>
        </div>

        <div className="space-y-3">
          {loading && (
            <div role="status" className="text-center py-12 text-slate-400 text-xs">Loading live OpenAPI endpoints...</div>
          )}
          {!loading && !error && filtered.length === 0 && (
            <div className="text-center py-12 text-slate-500 text-sm">
              No endpoints matching your search criteria.
            </div>
          )}
          {!loading &&
            filtered.map((ep) => {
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

                    <div className="flex items-center gap-2 shrink-0">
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
                            Parameters
                          </div>
                          <code className="text-xs font-mono text-brand-400 bg-navy-900 px-2 py-1 rounded border border-navy-800 inline-block break-all">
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
                            cURL Example
                          </span>
                          <button
                            type="button"
                            onClick={() => handleCopy(ep.curlExample, epKey)}
                            className="min-h-[44px] sm:min-h-0 px-2 flex items-center gap-1 text-[11px] text-brand-400 hover:text-brand-300 transition-colors"
                          >
                            {copiedKey === epKey ? (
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
            })}
        </div>
      </div>
    </div>
  );
}
