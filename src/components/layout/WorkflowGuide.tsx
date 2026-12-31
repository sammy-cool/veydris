import Link from "next/link";
import { ArrowRight, Compass } from "lucide-react";

const guides = {
  overview: {
    goal: "Where should I start?",
    action: "Start with a local release check or choose an existing app to review saved evidence.",
    check: "An empty workspace leaves risk unknown. Start with the source or dependency file you have.",
    next: "Start a release review", href: "/dashboard/review",
  },
  targets: {
    goal: "Which app is this evidence about?",
    action: "Give the app a recognizable name and check its URL and environment. Keep staging and production separate.",
    check: "A new record starts unassessed. Registration alone tells you nothing about security or uptime.",
    next: "Review source", href: "/dashboard/code-analysis",
  },
  scans: {
    goal: "What did a previous run actually cover?",
    action: "Choose a history entry and check the target, time and completion status before reading its findings.",
    check: "A sample demonstrates the interface. Interrupted runs may have missed issues. Live network scans are paused.",
    next: "Review stored findings", href: "/dashboard/vulnerabilities",
  },
  vulnerabilities: {
    goal: "Which issue needs attention first?",
    action: "Filter by target and open status. Review the affected location and supporting evidence before assigning a disposition.",
    check: "After a fix, repeat the failing check and the surrounding user journey. A recorded resolution still needs verification.",
    next: "View reports", href: "/dashboard/reports",
  },
  "code-analysis": {
    goal: "Did my change introduce a problem?",
    action: "Replace any example with the changed file, remove secrets and check the language. Review each flagged line in context.",
    check: "Run the same rules after the fix and repeat the affected user journey. A passing file check covers only the submitted code.",
    next: "Check dependencies", href: "/dashboard/supply-chain",
  },
  "supply-chain": {
    goal: "Does my app use an affected package?",
    action: "Choose the ecosystem and replace any example with your manifest. Match the package and installed version against your lockfile.",
    check: "Unresolved ranges can leave gaps. After an upgrade, repeat the review and test the features that rely on that package.",
    next: "Review findings", href: "/dashboard/vulnerabilities",
  },
  compliance: {
    goal: "What evidence supports this control?",
    action: "Pick a framework and inspect the records linked to one control. Check their scope and date against the requirement.",
    check: "Missing records leave a gap. A mapping alone cannot certify compliance.",
    next: "Review report scope", href: "/dashboard/reports",
  },
  reports: {
    goal: "Can I share this report?",
    action: "Select the intended target. Check the preview, record counts and any truncation notice before exporting.",
    check: "Compare the downloaded scope with your selection. Include the observation date and any gaps when sharing.",
    next: "Check inventory", href: "/dashboard/targets",
  },
  "stress-test": {
    goal: "Can my release handle peak demand?",
    action: "Check one local page first. Then estimate visits during your busiest minute and compare staging recordings under matching conditions.",
    check: "Check both speed and correctness. A fast checkout can still charge the wrong amount.",
    next: "Read the performance guide", href: "/docs/performance-evidence",
  },
  settings: {
    goal: "Who can change this workspace?",
    action: "Review team roles and active keys. Match access to each person’s task and identify dependent jobs before revoking a key.",
    check: "Use an account with the intended role to verify access. Saved webhook preferences alone cannot confirm delivery.",
    next: "Review API access", href: "/dashboard/api-docs",
  },
  "api-docs": {
    goal: "How do I check an integration?",
    action: "Find the operation and read its authentication requirements. Begin with a read-only request in your own test workspace.",
    check: "Compare the response status, fields and workspace with your expectation. Generated examples contain placeholders.",
    next: "Review workspace access", href: "/dashboard/settings",
  },
};

export type Workflow = keyof typeof guides;

export function WorkflowGuide({ workflow }: Readonly<{ workflow: Workflow }>) {
  const guide = guides[workflow];
  return (
    <details className="group mx-3 mt-4 rounded-xl border border-navy-700 bg-navy-900 text-sm sm:mx-6">
      <summary className="flex min-h-12 cursor-pointer list-none items-center gap-3 rounded-xl px-4 py-3 font-semibold text-white focus-visible:ring-2 focus-visible:ring-brand-400">
        <Compass aria-hidden="true" className="h-5 w-5 shrink-0 text-brand-300" />
        {guide.goal}
        <ArrowRight aria-hidden="true" className="ml-auto h-4 w-4 shrink-0 text-brand-300 group-open:rotate-90" />
      </summary>
      <div className="grid gap-4 border-t border-navy-800 p-4 leading-relaxed text-slate-300 md:grid-cols-2">
        <p><strong className="block text-brand-300">Start here</strong>{guide.action}</p>
        <p><strong className="block text-brand-300">Check the result</strong>{guide.check}</p>
        <Link className="inline-flex min-h-11 items-center gap-2 font-semibold text-brand-300 underline underline-offset-4" href={guide.href}>
          {guide.next}<ArrowRight aria-hidden="true" className="h-4 w-4" />
        </Link>
      </div>
    </details>
  );
}
