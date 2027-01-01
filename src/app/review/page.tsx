import Link from "next/link";
import { ReleaseReview } from "./ReleaseReview";

import { PUBLIC_PAGES, publicMetadata } from "@/config/discovery";

export const metadata = publicMetadata(PUBLIC_PAGES.review);

export default function ReviewPage() {
  return <main className="mx-auto max-w-5xl space-y-6 px-4 py-6 sm:px-8 sm:py-10">
    <nav aria-label="Review navigation" className="flex flex-wrap justify-between gap-3 text-sm">
      <Link href="/" className="inline-flex min-h-11 items-center font-semibold text-white">← Veydris</Link>
      <Link href="/docs/performance-evidence" target="_blank" rel="noopener" className="inline-flex min-h-11 items-center text-brand-300 underline">Performance guide ↗</Link>
    </nav>
    <h1 className="text-3xl font-semibold tracking-tight sm:text-5xl">What do you need to check?</h1>
    <p className="max-w-2xl text-slate-300">Choose what you want to check below. You can record a browser task now and add timings from a local build when you have them. No account required.</p>
    <div className="flex flex-wrap gap-x-6">
      <a className="inline-flex min-h-11 items-center text-brand-300 underline" href="#browser-check">Record a browser task</a>
      <Link className="inline-flex min-h-11 items-center text-brand-300 underline" href="/dashboard/review" prefetch={false}>Sign in to review a registered application →</Link>
    </div>
    <ReleaseReview />
  </main>;
}
