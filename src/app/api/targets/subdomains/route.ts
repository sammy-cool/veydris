import { NextResponse } from "next/server";
import { enforceRbac } from "@/lib/auth/rbac";
import { pausedExternalOperation } from "@/lib/sonar/externalEvidence";

export async function GET(req: Request) {
  const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR", "AUDITOR"]);
  if (!rbac.allowed) return rbac.errorResponse!;
  return NextResponse.json(pausedExternalOperation("subdomains"), { status: 409 });
}

export async function POST(req: Request) {
  const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR"]);
  if (!rbac.allowed) return rbac.errorResponse!;
  return NextResponse.json(pausedExternalOperation("subdomains"), { status: 409 });
}
