import Link from "next/link";
import { BRAND } from "@/config/brand";
import { PUBLIC_PAGES } from "@/config/discovery";

export default function DocsLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <div className="min-h-screen bg-navy-950 text-slate-200">
      <a href="#main-content" className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 focus:bg-navy-900 focus:px-4 focus:py-3 focus:text-white">Skip to main content</a>
      <header className="border-b border-navy-800">
        <div className="max-w-5xl mx-auto px-4 sm:px-8 py-4 flex flex-wrap items-center justify-between gap-3">
          <Link href="/" className="font-semibold text-xl text-white min-h-[44px] inline-flex items-center">{BRAND.name}</Link>
          <a href={BRAND.githubRepoUrl} className="text-sm text-brand-300 underline underline-offset-4 min-h-[44px] inline-flex items-center">Source on GitHub</a>
        </div>
      </header>
      <div className="max-w-5xl mx-auto px-4 sm:px-8 py-8 grid gap-8 md:grid-cols-[12rem_minmax(0,1fr)] md:py-12">
        <nav aria-label="Documentation" className="flex flex-col gap-1 text-sm md:border-r md:border-navy-800 md:pr-4">
          <Link href={PUBLIC_PAGES.docs.path} className="min-h-[44px] flex items-center text-brand-300 underline underline-offset-4">Overview</Link>
          <Link href={PUBLIC_PAGES.hosting.path} className="min-h-[44px] flex items-center text-brand-300 underline underline-offset-4">Self-hosting</Link>
          <Link href={PUBLIC_PAGES.performance.path} className="min-h-[44px] flex items-center text-brand-300 underline underline-offset-4">Performance evidence</Link>
          <Link href={PUBLIC_PAGES.scanning.path} className="min-h-[44px] flex items-center text-brand-300 underline underline-offset-4">Security scanning</Link>
        </nav>
        <main id="main-content" tabIndex={-1} className="min-w-0 max-w-3xl space-y-8 text-base leading-relaxed [&_h1]:text-3xl sm:[&_h1]:text-4xl [&_h1]:font-semibold [&_h1]:tracking-tight [&_h1]:text-white [&_h2]:text-xl [&_h2]:font-semibold [&_h2]:text-white [&_section]:space-y-3 [&_a]:text-brand-300 [&_a]:underline [&_a]:underline-offset-4 [&_pre]:overflow-x-auto [&_pre]:rounded-lg [&_pre]:border [&_pre]:border-navy-800 [&_pre]:bg-navy-900 [&_pre]:p-4 [&_pre]:text-sm [&_code]:break-words [&_ol]:list-decimal [&_ol]:pl-6 [&_li]:pl-1 [&_li]:mb-2">
          {children}
        </main>
      </div>
      <footer className="border-t border-navy-800 px-4 py-6 text-sm text-slate-400 max-w-5xl mx-auto">
        MIT-licensed software. Only assess systems you own or have explicit permission to test. {" "}
        <a className="underline text-brand-300" href={`${BRAND.githubRepoUrl}/blob/main/SECURITY.md`}>Report a security issue privately.</a>
      </footer>
    </div>
  );
}
