export default function WebsiteCheckLoading() {
  return <main aria-busy="true" className="mx-auto max-w-3xl space-y-4 px-4 py-6 sm:px-8 sm:py-10">
    <p role="status">Opening website check…</p>
    <div aria-hidden="true" className="h-32 rounded-xl border border-navy-700 bg-navy-900 motion-safe:animate-pulse" />
  </main>;
}
