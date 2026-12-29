"use client";

import React from "react";
import { CAPABILITY_IDS, CAPABILITY_VIEWS, nextCapability } from "@/config/public-capabilities";
import type { HeroTabId } from "./ThreatShield3D";

export function HeroControlPlane({ activeTab, onSelectTab }: {
  activeTab: HeroTabId;
  onSelectTab: (tab: HeroTabId) => void;
}) {
  return (
    <section id="capability-preview" aria-label="Capability overview" className="mt-8 max-w-5xl mx-auto rounded-2xl border border-navy-700 bg-navy-900/70 p-4 sm:p-6 space-y-5">
      <div className="flex flex-wrap justify-between items-center gap-3">
        <h2 className="text-lg font-semibold text-white">Explore the workspace</h2>
        <span className="text-xs text-slate-300">Availability guide · not live results</span>
      </div>
      <div role="tablist" aria-label="Capability views" className="flex flex-wrap gap-2" onKeyDown={(event) => {
        const next = nextCapability(activeTab, event.key);
        if (!next) return;
        event.preventDefault();
        onSelectTab(next);
        document.getElementById(`hero-tab-${next}`)?.focus();
      }}>
        {CAPABILITY_IDS.map(id => (
          <button key={id} id={`hero-tab-${id}`} role="tab" type="button" aria-selected={activeTab === id}
            aria-controls={`hero-tabpanel-${id}`} tabIndex={activeTab === id ? 0 : -1} onClick={() => onSelectTab(id)}
            className={`min-h-[44px] px-3 rounded-lg border text-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-400 ${activeTab === id ? "bg-brand-600 text-white border-brand-400" : "bg-navy-950 text-slate-300 border-navy-700 hover:text-white"}`}>
            {CAPABILITY_VIEWS[id].label}
          </button>
        ))}
      </div>
      {CAPABILITY_IDS.map(id => (
        <div key={id} id={`hero-tabpanel-${id}`} role="tabpanel" aria-labelledby={`hero-tab-${id}`} hidden={activeTab !== id} tabIndex={0} className="space-y-4 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-400 rounded-lg">
          <dl className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
            {CAPABILITY_VIEWS[id].items.map(item => (
              <div key={item.title} className="min-w-0 rounded-lg border border-navy-700 bg-navy-950 p-3">
                <dt className="text-xs text-slate-400">{item.title}</dt>
                <dd className="mt-2 text-sm font-medium text-white break-words">{item.value}</dd>
              </div>
            ))}
          </dl>
          <p className="text-sm text-slate-300 leading-relaxed">{CAPABILITY_VIEWS[id].detail}</p>
        </div>
      ))}
    </section>
  );
}
