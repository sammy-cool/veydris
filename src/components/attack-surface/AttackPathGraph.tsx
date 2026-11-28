"use client";

import React, { useState } from "react";
import {
  ShieldAlert,
  Globe,
  Radio,
  Server,
  Database,
  Key,
  Flame,
  CheckCircle2,
} from "lucide-react";
import { TargetDto, VulnerabilityDto } from "@/types";
import { Badge } from "@/components/ui/Badge";
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/Card";

interface AttackPathGraphProps {
  targets: TargetDto[];
  vulnerabilities?: VulnerabilityDto[];
  onSelectVulnerability?: (vuln: VulnerabilityDto) => void;
}

interface AttackChain {
  id: string;
  targetName: string;
  targetUrl: string;
  entrypoint: string;
  vulnerabilityTitle: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  cwe: string;
  blastRadius: string;
  impactType: "DATA_BREACH" | "ACCOUNT_TAKEOVER" | "RCE" | "TRAFFIC_HIJACK";
  remediationAdvice: string;
}

const MOCK_ATTACK_CHAINS: AttackChain[] = [
  {
    id: "chain-1",
    targetName: "Production API Gateway",
    targetUrl: "https://api.veydris.io",
    entrypoint: "POST /v1/auth/token (Port 443)",
    vulnerabilityTitle: "Missing Strict-Transport-Security (HSTS)",
    severity: "MEDIUM",
    cwe: "CWE-693",
    blastRadius: "MITM Downgrade & Session Token Interception",
    impactType: "TRAFFIC_HIJACK",
    remediationAdvice: "Add max-age=63072000; includeSubDomains; preload header at edge reverse-proxy.",
  },
  {
    id: "chain-2",
    targetName: "Staging Dashboard & Web App",
    targetUrl: "https://staging.veydris.io",
    entrypoint: "GET /api/search?q= (Port 443)",
    vulnerabilityTitle: "Unsanitized Query SQL Injection",
    severity: "CRITICAL",
    cwe: "CWE-89",
    blastRadius: "Database Exfiltration & Lateral Privilege Escalation",
    impactType: "DATA_BREACH",
    remediationAdvice: "Replace dynamic SQL concatenation with parameterized prepared statements.",
  },
  {
    id: "chain-3",
    targetName: "Auth & Identity Provider",
    targetUrl: "https://auth.veydris.io",
    entrypoint: "POST /oauth/callback (Port 443)",
    vulnerabilityTitle: "Insecure Direct Object Reference (IDOR)",
    severity: "HIGH",
    cwe: "CWE-639",
    blastRadius: "Cross-Tenant Account Takeover & Token Forgery",
    impactType: "ACCOUNT_TAKEOVER",
    remediationAdvice: "Enforce server-side session user ownership checks on all resource ID lookups.",
  },
  {
    id: "chain-4",
    targetName: "Legacy Payment Gateway",
    targetUrl: "https://pay.veydris.internal",
    entrypoint: "POST /webhook/dispatch (Port 8080)",
    vulnerabilityTitle: "Remote Code Execution via YAML Deserialization",
    severity: "CRITICAL",
    cwe: "CWE-502",
    blastRadius: "Container Root Compromise & Host Cluster Access",
    impactType: "RCE",
    remediationAdvice: "Disable unsafe YAML loader and restrict internal network binding to localhost.",
  },
];

function getSeverityBadgeStyle(sev: string): string {
  switch (sev) {
    case "CRITICAL":
      return "border-red-500/50 bg-red-950/30 text-red-300";
    case "HIGH":
      return "border-orange-500/50 bg-orange-950/30 text-orange-300";
    case "MEDIUM":
      return "border-amber-500/50 bg-amber-950/30 text-amber-300";
    default:
      return "border-sky-500/50 bg-sky-950/30 text-sky-300";
  }
}

function getImpactIcon(impact: AttackChain["impactType"]) {
  switch (impact) {
    case "DATA_BREACH":
      return <Database className="w-4 h-4 text-rose-400" />;
    case "ACCOUNT_TAKEOVER":
      return <Key className="w-4 h-4 text-orange-400" />;
    case "RCE":
      return <Flame className="w-4 h-4 text-red-500 animate-pulse" />;
    case "TRAFFIC_HIJACK":
    default:
      return <Radio className="w-4 h-4 text-amber-400" />;
  }
}

export function AttackPathGraph({ targets }: AttackPathGraphProps) {
  const [selectedChainId, setSelectedChainId] = useState<string>("chain-2");
  const [targetFilter, setTargetFilter] = useState<string>("ALL");

  const chains = MOCK_ATTACK_CHAINS.filter(
    (c) => targetFilter === "ALL" || c.targetUrl.includes(targetFilter)
  );

  const activeChain = chains.find((c) => c.id === selectedChainId) || chains[0];

  return (
    <div className="space-y-6">
      {/* Controls & Filter Bar */}
      <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3 p-4 rounded-xl bg-navy-950 border border-navy-800">
        <div>
          <span className="text-xs font-semibold text-white flex items-center gap-1.5">
            <Radio className="w-4 h-4 text-brand-400" />
            <span>Interactive Attack Surface &amp; Blast Radius Topology</span>
          </span>
          <p className="text-[11px] text-slate-400 mt-0.5">
            Traces multi-hop threat trajectories from initial external perimeter to ultimate blast radius.
          </p>
        </div>

        <div className="flex items-center gap-3">
          <label htmlFor="attack-target-filter" className="text-xs text-slate-400 whitespace-nowrap">Filter Target:</label>
          <select
            id="attack-target-filter"
            value={targetFilter}
            onChange={(e) => setTargetFilter(e.target.value)}
            className="h-8 px-2.5 rounded-lg bg-navy-900 border border-navy-700 text-xs text-white focus:outline-none focus:border-brand-500"
          >
            <option value="ALL">All Perimeter Targets ({targets.length})</option>
            {targets.map((t) => (
              <option key={t.id} value={t.url}>
                {t.name}
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* Visual Multi-Hop Topology Canvas */}
      <Card className="border-brand-500/20 overflow-hidden">
        <CardHeader className="bg-navy-950/60 border-b border-navy-800 pb-3">
          <CardTitle className="text-xs flex items-center justify-between">
            <span className="flex items-center gap-2">
              <span className="w-2 h-2 rounded-full bg-emerald-400 animate-ping" />
              <span>Active Threat Vector Mapping</span>
            </span>
            <span className="text-[10px] font-mono text-slate-400">
              Showing {chains.length} Exploit Trajectories
            </span>
          </CardTitle>
        </CardHeader>
        <CardContent className="p-4 sm:p-6 space-y-6">
          {!activeChain ? (
            <div className="p-6 rounded-xl bg-navy-950 border border-navy-800 text-center text-xs text-slate-400">
              No pre-mapped exploit trajectories match this target filter yet. Run a DAST or BAS scan to map multi-hop attack paths.
            </div>
          ) : (
          <>
          <div className="grid grid-cols-1 md:grid-cols-4 gap-4 relative">
            {/* Step 1: Perimeter Asset */}
            <div className="p-4 rounded-xl bg-navy-950 border border-navy-800 space-y-2 relative group hover:border-brand-500/50 transition-all">
              <div className="text-[10px] uppercase font-mono text-slate-500 tracking-wider">
                Stage 1 &bull; Perimeter Ingress
              </div>
              <div className="flex items-center gap-2">
                <div className="w-8 h-8 rounded-lg bg-brand-500/10 flex items-center justify-center text-brand-400">
                  <Globe className="w-4 h-4" />
                </div>
                <div className="min-w-0">
                  <div className="text-xs font-bold text-white truncate">{activeChain.targetName}</div>
                  <div className="text-[10px] font-mono text-slate-400 truncate">{activeChain.targetUrl}</div>
                </div>
              </div>
              <div className="text-[11px] text-slate-400 leading-tight pt-1">
                Public internet DNS resolution with active TLS endpoints.
              </div>
            </div>

            {/* Step 2: Exposed Service / Route */}
            <div className="p-4 rounded-xl bg-navy-950 border border-navy-800 space-y-2 relative group hover:border-brand-500/50 transition-all">
              <div className="text-[10px] uppercase font-mono text-slate-500 tracking-wider">
                Stage 2 &bull; Exposed Endpoint
              </div>
              <div className="flex items-center gap-2">
                <div className="w-8 h-8 rounded-lg bg-blue-500/10 flex items-center justify-center text-blue-400">
                  <Server className="w-4 h-4" />
                </div>
                <div className="min-w-0">
                  <div className="text-xs font-mono font-bold text-slate-200 truncate">{activeChain.entrypoint}</div>
                  <span className="text-[10px] text-emerald-400">Public HTTP Route</span>
                </div>
              </div>
              <div className="text-[11px] text-slate-400 leading-tight pt-1">
                Accepts untrusted input without sufficient perimeter rate-limiting.
              </div>
            </div>

            {/* Step 3: Vulnerability Inflection Point */}
            <div className={`p-4 rounded-xl border space-y-2 relative transition-all ${getSeverityBadgeStyle(activeChain.severity)}`}>
              <div className="text-[10px] uppercase font-mono tracking-wider font-semibold">
                Stage 3 &bull; Exploited Weakness
              </div>
              <div className="flex items-center gap-2">
                <div className="w-8 h-8 rounded-lg bg-red-500/10 flex items-center justify-center text-red-400">
                  <ShieldAlert className="w-4 h-4" />
                </div>
                <div className="min-w-0">
                  <div className="text-xs font-bold truncate text-white">{activeChain.vulnerabilityTitle}</div>
                  <span className="text-[10px] font-mono text-amber-300 font-bold">{activeChain.cwe}</span>
                </div>
              </div>
              <div className="text-[11px] text-slate-300 leading-tight pt-1">
                Zero-barrier exploit primitive identified by DAST scanner engine.
              </div>
            </div>

            {/* Step 4: Blast Radius Impact */}
            <div className="p-4 rounded-xl bg-rose-950/20 border border-rose-500/30 space-y-2 relative">
              <div className="text-[10px] uppercase font-mono text-rose-400 tracking-wider font-bold">
                Stage 4 &bull; Blast Radius
              </div>
              <div className="flex items-center gap-2">
                <div className="w-8 h-8 rounded-lg bg-rose-500/20 flex items-center justify-center text-rose-400">
                  {getImpactIcon(activeChain.impactType)}
                </div>
                <div className="min-w-0">
                  <div className="text-xs font-bold text-white truncate">{activeChain.blastRadius}</div>
                  <span className="text-[10px] font-mono text-rose-400 uppercase font-semibold">
                    {activeChain.impactType.replace("_", " ")}
                  </span>
                </div>
              </div>
              <div className="text-[11px] text-slate-300 leading-tight pt-1">
                Critical enterprise business impact requiring immediate remediation.
              </div>
            </div>
          </div>

          {/* Remediation Callout */}
          <div className="p-4 rounded-xl bg-brand-950/40 border border-brand-500/30 flex items-start gap-3">
            <CheckCircle2 className="w-5 h-5 text-emerald-400 shrink-0 mt-0.5" />
            <div className="space-y-1">
              <span className="text-xs font-bold text-brand-300">
                Recommended Root-Cause Remediation:
              </span>
              <p className="text-xs text-slate-300 leading-relaxed font-mono">
                {activeChain.remediationAdvice}
              </p>
            </div>
          </div>

          {/* Exploit Chains Selector Table */}
          <div className="space-y-2">
            <div className="text-xs font-semibold text-slate-300">Select Attack Trajectory to Trace:</div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              {chains.map((chain) => {
                const isSelected = chain.id === activeChain.id;
                return (
                  <button
                    key={chain.id}
                    onClick={() => setSelectedChainId(chain.id)}
                    className={`p-3 rounded-lg border text-left transition-all flex items-center justify-between gap-3 ${
                      isSelected
                        ? "bg-brand-500/15 border-brand-500 text-white shadow-sm ring-1 ring-brand-500/30"
                        : "bg-navy-950 border-navy-800 text-slate-400 hover:text-white hover:border-navy-700"
                    }`}
                  >
                    <div className="min-w-0 space-y-0.5">
                      <div className="text-xs font-semibold text-white truncate flex items-center gap-2">
                        <span>{chain.vulnerabilityTitle}</span>
                        <span className="text-[10px] font-mono text-slate-400 font-normal">({chain.cwe})</span>
                      </div>
                      <div className="text-[11px] text-slate-400 truncate font-mono">
                        {chain.targetName} &bull; {chain.entrypoint}
                      </div>
                    </div>
                    <Badge variant={chain.severity}>{chain.severity}</Badge>
                  </button>
                );
              })}
            </div>
          </div>
          </>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
