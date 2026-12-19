import { NextResponse } from "next/server";
import { findVulnerabilityById } from "@/lib/repositories/vulnerabilityRepository";
import { enforceRbac } from "@/lib/auth/rbac";
import { parseJsonBody } from "@/lib/api/apiResponse";
import { pausedVerification } from "@/lib/remediation/findingDisposition";

// No network or code-analysis inference is allowed on this compatibility endpoint.
export async function POST(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR"]);
    if (!rbac.allowed) return rbac.errorResponse!;

    const parsedBody = await parseJsonBody<Record<string, unknown>>(req);
    if (!parsedBody.ok) return parsedBody.response;
    const { id } = parsedBody.data;
    if (typeof id !== "string" || !id.trim() || id.length > 200) {
      return NextResponse.json({ error: "Valid vulnerability id is required" }, { status: 400 });
    }

    const finding = await findVulnerabilityById(id, rbac.auth.workspaceId);
    if (!finding) return NextResponse.json({ error: "Vulnerability not found" }, { status: 404 });

    return NextResponse.json(pausedVerification(finding), { status: 409, headers: { "Cache-Control": "no-store" } });
  } catch {
    return NextResponse.json({ error: "Failed to read remediation review status" }, { status: 500 });
  }
}
