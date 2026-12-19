import { NextResponse } from "next/server";
import { enforceRbac } from "@/lib/auth/rbac";
import { pausedExternalOperation } from "@/lib/sonar/externalEvidence";

export async function POST(req: Request) {
  const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR"]);
  if (!rbac.allowed) return rbac.errorResponse!;
  return NextResponse.json(pausedExternalOperation("sonar"), { status: 409 });
}
