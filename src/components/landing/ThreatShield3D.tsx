"use client";

import Image from "next/image";

export type HeroTabId = "dast" | "sast" | "sbom";

const ENGINE_NODES: { label: string; tab: HeroTabId }[] = [
  { label: "DAST", tab: "dast" },
  { label: "SAST", tab: "sast" },
  { label: "SBOM", tab: "sbom" },
  { label: "WAF", tab: "sast" },
  { label: "BAS", tab: "sbom" },
];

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
        {ENGINE_NODES.map((node) => (
          <button
            key={node.label}
            type="button"
            onClick={() => onSelectTab(node.tab)}
            aria-label={`Inspect ${node.label} engine`}
            aria-pressed={activeTab === node.tab}
            className={`min-h-[44px] px-3 rounded-lg border text-xs font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-400 ${
              activeTab === node.tab
                ? "bg-brand-600 text-white border-brand-400"
                : "bg-navy-900 text-slate-200 border-navy-700 hover:border-brand-400 hover:text-white"
            }`}
          >
            {node.label}
          </button>
        ))}
      </div>
      <figcaption className="mt-3 text-center text-xs leading-relaxed text-slate-400">
        Conceptual security illustration. Select a capability to explore the sample console below.
      </figcaption>
    </figure>
  );
}
