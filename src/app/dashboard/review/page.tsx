import Link from "next/link";
import { TARGET_PAGE_SIZE } from "@/lib/dashboard/targetPage";
import { headers } from "next/headers";
import { redirect } from "next/navigation";
import { TopHeader } from "@/components/layout/TopHeader";
import { validateRequestAuth } from "@/lib/auth/apiKeyValidator";
import { prisma } from "@/lib/db/prisma";
import { WorkspaceReview } from "./WorkspaceReview";

export default async function WorkspaceReviewPage({ searchParams }: {
  searchParams: Promise<{ page?: string }>;
}) {
  const incoming = await headers();
  const session = await validateRequestAuth(new Request("https://veydris.invalid/dashboard/review", {
    headers: { cookie: incoming.get("cookie") ?? "" },
  }));
  if (!session.authenticated || session.source !== "internal_session" || !session.workspaceId)
    redirect("/review/session");
  const requested = Number((await searchParams).page);
  const offset = (requested - 1) * TARGET_PAGE_SIZE;
  const page = Number.isSafeInteger(requested) && requested > 0 && offset <= 2_147_483_647 ? requested : 1;
  const targets = await prisma.target.findMany({
    where: { workspaceId: session.workspaceId },
    skip: (page - 1) * TARGET_PAGE_SIZE,
    take: TARGET_PAGE_SIZE + 1,
    select: { id: true, name: true, environment: true },
    orderBy: [{ name: "asc" }, { id: "asc" }],
  });
  if (page > 1 && !targets.length) redirect("/dashboard/review");
  return <>
    <TopHeader title="Workspace release review" description="Choose the application and build before you measure it." />
    <div className="mx-auto w-full max-w-5xl p-4 sm:p-6">
      <WorkspaceReview key={session.workspaceId + ":" + page} targets={targets.slice(0, TARGET_PAGE_SIZE)}
        pagination={(page > 1 || targets.length > TARGET_PAGE_SIZE) && <nav aria-label="Application pages" className="flex flex-wrap gap-4">
          {page > 1 && <Link className="inline-flex min-h-11 items-center underline" href={`?page=${page - 1}`}>Previous applications</Link>}
          {targets.length > TARGET_PAGE_SIZE && <Link className="inline-flex min-h-11 items-center underline" href={`?page=${page + 1}`}>More applications</Link>}
        </nav>} />
    </div>
  </>;
}
