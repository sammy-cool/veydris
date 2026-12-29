"use client";

import Image from "next/image";

import { CAPABILITY_IDS, CAPABILITY_VIEWS, type CapabilityView } from "@/config/public-capabilities";

export type HeroTabId = CapabilityView;

export function ThreatShield3D({
  activeTab,
  onSelectTab,
}: {
  activeTab: HeroTabId;
  onSelectTab: (tab: HeroTabId) => void;
}) {
  return (
    <figure className="w-full max-w-[520px] mx-auto min-w-0">
      <Image
        src="/illustrations/security-sphere.svg"
        alt=""
        width={520}
        height={400}
        unoptimized
        loading="eager"
        className="w-full h-auto"
      />
      <div role="group" aria-label="Explore security capabilities" className="flex flex-wrap justify-center gap-2">
        {CAPABILITY_IDS.map((id) => (
          <button
            key={CAPABILITY_VIEWS[id].label}
            type="button"
            onClick={() => onSelectTab(id)}
            aria-label={`Explore ${CAPABILITY_VIEWS[id].label}`}
            aria-pressed={activeTab === id}
            className={`min-h-[44px] px-3 rounded-lg border text-xs font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-400 ${
              activeTab === id
                ? "bg-brand-600 text-white border-brand-400"
                : "bg-navy-900 text-slate-200 border-navy-700 hover:border-brand-400 hover:text-white"
            }`}
          >
            {CAPABILITY_VIEWS[id].label}
          </button>
        ))}
      </div>
      <figcaption className="mt-3 text-center text-xs leading-relaxed text-slate-400">
        Conceptual security illustration. Select a capability to explore the availability guide below.
      </figcaption>
    </figure>
  );
}
