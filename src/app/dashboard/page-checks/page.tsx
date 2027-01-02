import { PageChecks } from "./PageChecks";

export default async function PageChecksPage({ searchParams }: {
  searchParams: Promise<{ run?: string }>;
}) {
  const { run } = await searchParams;
  return <PageChecks run={typeof run === "string" ? run : undefined} />;
}
