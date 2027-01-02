import { firstPublicFix, type WebsiteCheck } from "./publicPages";

export const publicBuildNotes = {
  unknown: "Build revision unavailable. These HTTP results cannot identify a release.",
  partial: "Some responses have no build revision. This run cannot be tied to one release.",
  mixed: "Different build revisions responded. Wait for the rollout to finish, then check again.",
};

export const publicTitleNotes = {
  present: "Page title present",
  missing: "Page title missing",
  unknown: "Page title could not be verified",
};

export function publicScope(report: WebsiteCheck) {
  if (report.unchecked !== undefined) {
    return "Scope: selected public sitemap routes, HTTP responses and returned HTML metadata. Search indexing, browser rendering, security and traffic capacity are outside this check.";
  }
  return "Scope: public sitemap, homepage HTML links when checked, HTTP responses and metadata in returned HTML. Search engine indexing, rendering, sign-in, security and traffic capacity are outside this check.";
}

function pageLine(page: WebsiteCheck["pages"][number]) {
  const source = page.source === "homepage" ? "Homepage link" : "Sitemap";
  const details = [page.observation];
  if (page.passed) {
    if (page.title) details.push(publicTitleNotes[page.title]);
    if (page.indexDirective) details.push(`Robots meta tag: \`${page.indexDirective}\``);
    if (page.canonicalMismatch) details.push("Different HTML canonical");
  }
  return `- \`${page.path}\` (${source}): ${details.join(" · ")}`;
}

export type PreviousReportReason = "rechecking" | "unavailable";

export function comparePublicTitles(earlier: WebsiteCheck, current: WebsiteCheck) {
  const comparison = { compared: 0, resolved: [] as string[], regressed: [] as string[] };
  if (earlier.build.state === "mixed" || current.build.state === "mixed") return comparison;
  const baseline = new Map(earlier.pages.map(page => [page.path, page]));
  for (const page of current.pages) {
    const before = baseline.get(page.path);
    if (!before?.passed || !page.passed || !hasMeasuredTitle(before.title) || !hasMeasuredTitle(page.title)) continue;
    comparison.compared++;
    if (before.title === page.title) continue;
    (page.title === "present" ? comparison.resolved : comparison.regressed).push(page.path);
  }
  return comparison;
}

function hasMeasuredTitle(title: keyof typeof publicTitleNotes | undefined) {
  return title === "present" || title === "missing";
}

export function publicReportMarkdown(report: WebsiteCheck, previous?: PreviousReportReason, earlier?: WebsiteCheck): string {
  const { checkedAt, build, pages, omitted, stopped } = report;
  const buildNote = build.state === "matched" ? `Reported build: \`${build.revision}\`` : publicBuildNotes[build.state];
  const lines = [
    "## Veydris public page check",
    "",
    `- Check finished: ${checkedAt}`,
    `- ${buildNote}`,
    "",
  ];
  if (previous === "rechecking") lines.push("**Previous result.** A recheck was in progress when this summary was prepared.", "");
  if (previous === "unavailable") lines.push("**Previous result.** A more recent check did not produce a report.", "");
  const firstFix = firstPublicFix(report);
  if (firstFix) lines.push(`**Start here** · \`${firstFix.path}\` · ${firstFix.observation}`, firstFix.nextStep, "");
  if (pages.length) {
    lines.push(`HTML responses: ${pages.filter(page => page.passed).length}/${pages.length}.`, "", ...pages.map(pageLine), "");
  } else {
    lines.push("No eligible public pages were listed in this sitemap.", "");
  }
  if (omitted.length) lines.push(`Missing from the sitemap: ${omitted.map(path => "\`" + path + "\`").join(", ")}.`, "");
  if (stopped) lines.push("Stopped after rate limiting. Some discovered pages were not checked.", "");
  if (report.unchecked) lines.push(`${report.unchecked} more eligible sitemap routes were outside this check’s page limit.`, "");
  if (earlier && !previous) {
    const comparison = comparePublicTitles(earlier, report);
    lines.push("### Compared with the previous check", "",
      `${comparison.compared} pages with title evidence in both checks.`,
      ...comparison.resolved.map(path => `- Title now present: \`${path}\``),
      ...comparison.regressed.map(path => `- Title now missing: \`${path}\``), "");
  }
  lines.push(publicScope(report), "");
  return lines.join("\n");
}
