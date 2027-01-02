import { z } from "zod";

const observed = z.boolean().nullable();
const maxBytes = 64 * 1024;
export const singlePagePath = /^\/(?:[a-zA-Z0-9_-]+\/)*[a-zA-Z0-9_-]*$/;

export const pageEvidenceSchema = z.strictObject({
  format: z.literal("veydris-page-1"),
  path: z.string().max(129).regex(singlePagePath),
  observedAt: z.iso.datetime(),
  revision: z.string().regex(/^[a-f0-9]{40}$/).nullable(),
  status: z.number().int().min(100).max(599).nullable(),
  kind: z.enum(["html", "redirect", "unsupported", "blocked", "unavailable", "partial", "error"]),
  bytes: z.number().int().min(0).max(maxBytes).nullable(),
  checks: z.strictObject({
    title: observed, language: observed, viewport: observed,
    headingCount: z.number().int().min(0).max(maxBytes).nullable(),
    canonical: observed, robotsNoindex: observed, cacheControl: observed,
    contentSecurityPolicy: observed, contentSecurityPolicyReportOnly: observed, frameOptions: observed,
  }),
}).refine(run => run.kind === "html"
  ? run.status === 200 && run.bytes !== null
  : ["title", "language", "viewport", "headingCount", "canonical", "robotsNoindex"].every(
    key => run.checks[key as keyof typeof run.checks] === null,
  ), "HTML findings require a complete, eligible HTML response.");

export type PageEvidence = z.infer<typeof pageEvidenceSchema>;

// Apply the collector's response invariants to new imports. Older stored
// reports continue to use the original v1 decoder.
export const pageEvidenceImportSchema = pageEvidenceSchema.refine(run => {
  if (run.kind === "unavailable") {
    return run.status === null && run.bytes === null && run.revision === null
      && Object.values(run.checks).every(value => value === null);
  }
  return run.status !== null && (run.kind !== "html" || Boolean(run.bytes));
}, "Response observations require an HTTP response and HTML checks require a nonempty body.");

export const pageTitleRule = {
  id: "title.present",
  version: 1,
  impact: "A descriptive title helps people recognize this page in tabs, bookmarks and assistive technology.",
  fix: "Set a descriptive title in the document head or the route’s metadata.",
  verify: "Rebuild, run the check again on the same path and review the wording in a browser.",
  reference: "https://www.w3.org/WAI/WCAG22/Understanding/page-titled.html",
} as const;

export function comparePageEvidence(earlier: PageEvidence, current: PageEvidence) {
  if (earlier.path !== current.path || earlier.format !== current.format ||
      Date.parse(earlier.observedAt) >= Date.parse(current.observedAt)) return "Incompatible";
  if (earlier.kind !== "html" || current.kind !== "html") return "Inconclusive";
  const before = earlier.checks.title;
  const after = current.checks.title;
  if (before === null || after === null) return "Inconclusive";
  if (before && !after) return "New";
  if (!before && after) return "Resolved";
  return after ? "Passed in both" : "Still present";
}
