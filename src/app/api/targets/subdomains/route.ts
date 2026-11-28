import { NextResponse } from "next/server";
import { enumerateSubdomains, extractDomain } from "@/lib/scanner/subdomainEnumerator";
import { prisma } from "@/lib/db/prisma";
import { enforceRbac } from "@/lib/auth/rbac";
import { parseJsonBody } from "@/lib/api/apiResponse";

export async function GET(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR", "AUDITOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const { searchParams } = new URL(req.url);
    const domain = searchParams.get("domain");

    if (!domain) {
      return NextResponse.json({ error: "Query parameter 'domain' is required" }, { status: 400 });
    }

    const apex = extractDomain(domain);
    const discovered = await enumerateSubdomains(apex);

    return NextResponse.json({
      apexDomain: apex,
      totalDiscovered: discovered.length,
      subdomains: discovered,
    });
  } catch (error: any) {
    return NextResponse.json(
      { error: "Subdomain discovery failed", details: error.message },
      { status: 500 }
    );
  }
}

export async function POST(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const parsedBody = await parseJsonBody<Record<string, unknown>>(req);
    if (!parsedBody.ok) return parsedBody.response;
    const { domain, targetId } = parsedBody.data;

    let targetDomain = typeof domain === "string" ? domain : undefined;
    if (!targetDomain && typeof targetId === "string" && targetId.trim()) {
      const target = await prisma.target.findUnique({ where: { id: targetId } });
      if (target) {
        targetDomain = target.url;
      }
    }

    if (!targetDomain) {
      return NextResponse.json({ error: "domain or targetId is required" }, { status: 400 });
    }

    const apex = extractDomain(targetDomain);
    const discovered = await enumerateSubdomains(apex);

    return NextResponse.json({
      apexDomain: apex,
      totalDiscovered: discovered.length,
      subdomains: discovered,
    });
  } catch (error: any) {
    return NextResponse.json(
      { error: "Subdomain discovery failed", details: error.message },
      { status: 500 }
    );
  }
}
