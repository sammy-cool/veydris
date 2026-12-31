import { headers } from "next/headers";
import { redirect } from "next/navigation";
import { TopHeader } from "@/components/layout/TopHeader";
import { validateRequestAuth } from "@/lib/auth/apiKeyValidator";
import { prisma } from "@/lib/db/prisma";
import { WorkspaceReview } from "./WorkspaceReview";

export default async function WorkspaceReviewPage() {
  const incoming = await headers();
  const session = await validateRequestAuth(new Request("https://veydris.invalid/dashboard/review", {
    headers: { cookie: incoming.get("cookie") ?? "" },
  }));
  if (!session.authenticated || session.source !== "internal_session" || !session.workspaceId)
    redirect("/login?from=/dashboard/review");
  const targets = await prisma.target.findMany({
    where: { workspaceId: session.workspaceId },
    select: { id: true, name: true, environment: true },
    orderBy: [{ name: "asc" }, { id: "asc" }],
  });
  return <>
    <TopHeader title="Workspace release review" description="Choose the application and build before you measure it." />
    <div className="mx-auto w-full max-w-5xl p-4 sm:p-6">
      <WorkspaceReview key={session.workspaceId} targets={targets} />
    </div>
  </>;
}
