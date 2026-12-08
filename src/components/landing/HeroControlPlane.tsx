"use client";

import React from "react";
import { Radio, ShieldCheck, PackageCheck, Shield, Wrench } from "lucide-react";
import { Badge } from "@/components/ui/Badge";
import { InfoTooltip } from "@/components/ui/InfoTooltip";
import { BRAND } from "@/config/brand";
import type { SecurityGlossaryKey } from "@/config/glossary";
import type { HeroTabId } from "./ThreatShield3D";

interface TabMetrics {
  label: string;
  glossaryKey: SecurityGlossaryKey;
  icon: React.ComponentType<{ className?: string }>;
  kpis: { title: string; value: string; accentClass: string; cardClass: string; glossaryKey: SecurityGlossaryKey }[];
  streamText: string;
  badgeText: string;
}

const TAB_DATA: Record<HeroTabId, TabMetrics> = {
  dast: {
    label: "DAST & ASM",
    glossaryKey: "dast",
    icon: Shield,
    kpis: [
      {
        title: "Security Posture",
        value: "94/100 (Grade A)",
        accentClass: "text-emerald-400",
        cardClass: "border-emerald-500/35 bg-emerald-950/20",
        glossaryKey: "cvss",
      },
      {
        title: "DEFCON Status",
        value: "DEFCON 5 · Hardened",
        accentClass: "text-cyan-400",
        cardClass: "border-cyan-500/35 bg-cyan-950/20",
        glossaryKey: "defcon",
      },
      {
        title: "SAST & Secrets",
        value: "0 Blockers",
        accentClass: "text-emerald-400",
        cardClass: "border-emerald-500/35 bg-emerald-950/20",
        glossaryKey: "sast",
      },
      {
        title: "WAF & BAS Shield",
        value: "98% Deflected",
        accentClass: "text-indigo-400",
        cardClass: "border-indigo-500/35 bg-indigo-950/20",
        glossaryKey: "bas",
      },
    ],
    streamText: `[${BRAND.name} Engine] Sample preview: DAST + AST SAST + SBOM audit active • TLS 1.3 Valid`,
    badgeText: "Preview",
  },
  sast: {
    label: "SAST & WAF Patch",
    glossaryKey: "sast",
    icon: Wrench,
    kpis: [
      {
        title: "AST SAST & Secrets",
        value: "0 Blockers",
        accentClass: "text-emerald-400",
        cardClass: "border-emerald-500/35 bg-emerald-950/20",
        glossaryKey: "sast",
      },
      {
        title: "CIS Docker Audit",
        value: "Hardened",
        accentClass: "text-blue-400",
        cardClass: "border-blue-500/35 bg-blue-950/20",
        glossaryKey: "devsecops",
      },
      {
        title: "WAF Virtual Patch",
        value: "Nginx / Cloudflare",
        accentClass: "text-indigo-400",
        cardClass: "border-indigo-500/35 bg-indigo-950/20",
        glossaryKey: "waf",
      },
      {
        title: "GitHub PR Bot",
        value: "SARIF v2.1.0",
        accentClass: "text-slate-200",
        cardClass: "border-cyan-500/35 bg-cyan-950/20",
        glossaryKey: "compliance",
      },
    ],
    streamText: `[${BRAND.name} SAST] Sample preview: AST nodes & secrets audited; ModSecurity + Nginx virtual patch synthesized.`,
    badgeText: "Zero Leaks",
  },
  sbom: {
    label: "SBOM & BAS",
    glossaryKey: "sbom",
    icon: PackageCheck,
    kpis: [
      {
        title: "CycloneDX SBOM",
        value: "v1.5 Polyglot",
        accentClass: "text-cyan-400",
        cardClass: "border-cyan-500/35 bg-cyan-950/20",
        glossaryKey: "sbom",
      },
      {
        title: "CISA KEV Check",
        value: "0 Active KEVs",
        accentClass: "text-emerald-400",
        cardClass: "border-emerald-500/35 bg-emerald-950/20",
        glossaryKey: "sbom",
      },
      {
        title: "BAS Deflection",
        value: "98% Deflected",
        accentClass: "text-indigo-400",
        cardClass: "border-indigo-500/35 bg-indigo-950/20",
        glossaryKey: "bas",
      },
      {
        title: "Compliance Ready",
        value: "SOC2 · ISO · HIPAA",
        accentClass: "text-slate-200",
        cardClass: "border-blue-500/35 bg-blue-950/20",
        glossaryKey: "compliance",
      },
    ],
    streamText: `[${BRAND.name} BAS] Sample preview: SQLi/XSS/L7 storm & CycloneDX npm/PyPI/Go supply-chain audit.`,
    badgeText: "Hardened",
  },
};

function renderTabIcon(tab: HeroTabId) {
  if (tab === "sast") return <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />;
  if (tab === "sbom") return <PackageCheck className="w-4 h-4 text-cyan-400 shrink-0" />;
  return <Radio className="w-4 h-4 text-brand-400 animate-pulse shrink-0" />;
}

export function HeroControlPlane({
  activeTab,
  onSelectTab,
}: {
  activeTab: HeroTabId;
  onSelectTab: (tab: HeroTabId) => void;
}) {
  const current = TAB_DATA[activeTab];

  return (
    <div className="mt-8 max-w-5xl mx-auto">
      <div className="rounded-2xl bg-navy-900/70 backdrop-blur-xl border border-navy-700/70 p-2 shadow-2xl shadow-brand-950/50">
        <div className="bg-navy-950/90 rounded-xl p-4 sm:p-5 border border-navy-800/80 space-y-4">
          {/* Console Header + Interactive Mode Tabs */}
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 pb-3 border-b border-navy-800">
            <div className="flex items-center gap-2 min-w-0">
              <span className="w-3 h-3 rounded-full bg-red-500/80 inline-block shrink-0" />
              <span className="w-3 h-3 rounded-full bg-amber-500/80 inline-block shrink-0" />
              <span className="w-3 h-3 rounded-full bg-emerald-500/80 inline-block shrink-0" />
              <span className="text-xs font-mono text-slate-300 ml-2 truncate">
                {BRAND.name.toLowerCase()}-control-plane-01
              </span>
            </div>

            <div
              className="flex flex-wrap items-center gap-2"
              role="tablist"
              aria-label="Control Plane Views"
              onKeyDown={(e) => {
                const keys = Object.keys(TAB_DATA) as HeroTabId[];
                const idx = keys.indexOf(activeTab);
                if (e.key === "ArrowRight") {
                  e.preventDefault();
                  onSelectTab(keys[(idx + 1) % keys.length]);
                } else if (e.key === "ArrowLeft") {
                  e.preventDefault();
                  onSelectTab(keys[(idx - 1 + keys.length) % keys.length]);
                }
              }}
            >
              {(Object.keys(TAB_DATA) as HeroTabId[]).map((tabId) => {
                const isActive = activeTab === tabId;
                const Icon = TAB_DATA[tabId].icon;
                return (
                  <button
                    key={tabId}
                    id={`hero-tab-${tabId}`}
                    type="button"
                    role="tab"
                    aria-selected={isActive}
                    aria-controls={`hero-tabpanel-${tabId}`}
                    onClick={() => onSelectTab(tabId)}
                    className={`min-h-[44px] sm:min-h-[38px] px-3 py-1.5 rounded-lg text-xs font-medium inline-flex items-center gap-1.5 border transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-400 ${
                      isActive
                        ? "bg-brand-600/90 text-white border-brand-400 shadow-sm shadow-brand-500/30"
                        : "bg-navy-900 text-slate-300 border-navy-800 hover:text-white hover:border-navy-700"
                    }`}
                  >
                    <Icon className="w-3.5 h-3.5 shrink-0" />
                    <span>{TAB_DATA[tabId].label}</span>
                  </button>
                );
              })}
            </div>

            <div className="hidden lg:flex items-center gap-2 shrink-0">
              <span className="flex h-2 w-2 rounded-full bg-emerald-400 animate-ping" />
              <span className="text-xs font-semibold text-emerald-400">
                Sample View · Self-Audit ({BRAND.productionHost})
              </span>
            </div>
          </div>

          {/* KPI Highlights */}
          <div
            id={`hero-tabpanel-${activeTab}`}
            role="tabpanel"
            aria-labelledby={`hero-tab-${activeTab}`}
            className="grid grid-cols-2 lg:grid-cols-4 gap-3"
          >
            {current.kpis.map((kpi) => (
              <div
                key={kpi.title}
                className={`p-3.5 rounded-xl border min-w-0 shadow-sm ${kpi.cardClass}`}
              >
                <div className="flex items-center justify-between gap-1.5">
                  <span className="text-[11px] text-slate-300 truncate">{kpi.title}</span>
                  <InfoTooltip glossaryKey={kpi.glossaryKey} />
                </div>
                <div className={`text-base sm:text-lg font-bold mt-1 truncate ${kpi.accentClass}`}>
                  {kpi.value}
                </div>
              </div>
            ))}
          </div>

          {/* Live Activity Stream */}
          <div className="px-3.5 py-2.5 bg-navy-900/60 rounded-lg border border-navy-800 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs font-mono text-slate-300">
            <div className="flex items-center gap-2 min-w-0">
              {renderTabIcon(activeTab)}
              <span className="truncate">{current.streamText}</span>
            </div>
            <Badge variant="success" className="self-start sm:self-auto shrink-0">
              {current.badgeText}
            </Badge>
          </div>
        </div>
      </div>
    </div>
  );
}
