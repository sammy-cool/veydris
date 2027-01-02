import { SITE_CHECK_PATH } from "@/config/site-check.mjs";
import { PageChecks } from "./PageChecks";

export default async function PageChecksPage({ searchParams }: {
  searchParams: Promise<{ run?: string }>;
}) {
  const { run } = await searchParams;
  return <>
    <a href={SITE_CHECK_PATH} className="mx-4 mt-4 inline-flex min-h-11 items-center text-brand-300 underline sm:mx-6">
      Check a deployed website
    </a>
    <PageChecks run={typeof run === "string" ? run : undefined} />
  </>;
}
