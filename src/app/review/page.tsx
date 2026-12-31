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
    <p className="max-w-2xl text-slate-300">Compare local HTTP timings and check a real user task in your browser. Share the result in a pull request. Free to use without signing in.</p>
    <Link className="inline-flex min-h-11 items-center text-brand-300 underline" href="/dashboard/review" prefetch={false}>Use a workspace application and link a GitHub commit →</Link>
    <ReleaseReview />
  </main>;
}
