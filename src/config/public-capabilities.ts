/** Public capability descriptions track the functionality available today. */
export const PUBLIC_POSITIONING = {
  description: "Review public pages on this Veydris instance, compare local releases and verify fixes with evidence you can inspect.",
  availability: "Check an opted-in public site from your browser, or collect evidence locally. Hosted scanning and traffic tests are paused.",
} as const;

export const CAPABILITY_VIEWS = {
  dast: {
    label: "Asset & scan review",
    items: [
      { title: "Asset inventory", value: "Registered metadata" },
      { title: "DAST workflow", value: "Sample only" },
      { title: "Live network scans", value: "Paused" },
      { title: "Finding triage", value: "Recorded dispositions" },
    ],
    detail: "Simulations do not contact the target or establish security posture.",
  },
  sast: {
    label: "Source analysis",
    items: [
      { title: "Source input", value: "Supplied files" },
      { title: "Analysis", value: "Local rule matches" },
      { title: "Remediation", value: "Review guidance" },
      { title: "Repository revision", value: "Not verified" },
    ],
    detail: "Inspect source and secret findings; review proposed changes before applying them.",
  },
  sbom: {
    label: "Dependency review",
    items: [
      { title: "Inventory", value: "Supported manifests" },
      { title: "SBOM", value: "CycloneDX export" },
      { title: "Advisories", value: "Limited offline data" },
      { title: "OSV references", value: "Explicit opt-in" },
    ],
    detail: "No advisory matches do not establish dependency safety. Review input versions and data coverage.",
  },
} as const;

export type CapabilityView = keyof typeof CAPABILITY_VIEWS;
export const CAPABILITY_IDS = Object.keys(CAPABILITY_VIEWS) as CapabilityView[];

export function nextCapability(current: CapabilityView, key: string): CapabilityView | null {
  const index = CAPABILITY_IDS.indexOf(current);
  if (key === "Home") return CAPABILITY_IDS[0];
  if (key === "End") return CAPABILITY_IDS[CAPABILITY_IDS.length - 1];
  if (key === "ArrowRight") return CAPABILITY_IDS[(index + 1) % CAPABILITY_IDS.length];
  if (key === "ArrowLeft") return CAPABILITY_IDS[(index - 1 + CAPABILITY_IDS.length) % CAPABILITY_IDS.length];
  return null;
}
