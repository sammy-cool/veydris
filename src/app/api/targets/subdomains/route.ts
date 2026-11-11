import { NextResponse } from "next/server";
import { enumerateSubdomains, extractDomain } from "@/lib/scanner/subdomainEnumerator";
import { prisma } from "@/lib/db/prisma";
import { validateRequestAuth } from "@/lib/auth/apiKeyValidator";

export async function GET(req: Request) {
  try {
    const auth = await validateRequestAuth(req);
    if (!auth.authenticated) {
      return NextResponse.json(
        { error: "Unauthorized: Subdomain enumeration requires an active session or API token." },
        { status: 401 }
      );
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
    const auth = await validateRequestAuth(req);
    if (!auth.authenticated) {
      return NextResponse.json(
        { error: "Unauthorized: Subdomain enumeration requires an active session or API token." },
        { status: 401 }
      );
    }

    const body = await req.json();
    const { domain, targetId } = body;

    let targetDomain = domain;
    if (!targetDomain && targetId) {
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
