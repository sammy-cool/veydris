import { NextResponse } from "next/server";
import { enumerateSubdomains, extractDomain } from "@/lib/scanner/subdomainEnumerator";
import { findTargetById } from "@/lib/repositories/targetRepository";
import { enforceRbac } from "@/lib/auth/rbac";
import { parseJsonBody } from "@/lib/api/apiResponse";
import { checkRateLimit } from "@/lib/security/rateLimiter";
import { logger } from "@/lib/logger";

export async function GET(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR", "AUDITOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const rl = await checkRateLimit(
      `subdomains:${rbac.auth.userEmail || rbac.auth.keyId || "anonymous"}`,
      15,
      60_000
    );
    if (!rl.allowed) {
      return NextResponse.json(
        { error: "Rate limit exceeded for subdomain discovery. Please retry shortly." },
        { status: 429 }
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
  } catch (error: unknown) {
    logger.error("Subdomain discovery failed", { error });
    return NextResponse.json(
      { error: "Subdomain discovery failed" },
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

    const rl = await checkRateLimit(
      `subdomains:${rbac.auth.userEmail || rbac.auth.keyId || "anonymous"}`,
      15,
      60_000
    );
    if (!rl.allowed) {
      return NextResponse.json(
        { error: "Rate limit exceeded for subdomain discovery. Please retry shortly." },
        { status: 429 }
      );
    }

    const parsedBody = await parseJsonBody<Record<string, unknown>>(req);
    if (!parsedBody.ok) return parsedBody.response;
    const { domain, targetId } = parsedBody.data;

    let targetDomain = typeof domain === "string" ? domain.trim() : undefined;
    if (!targetDomain && typeof targetId === "string" && targetId.trim()) {
      const target = await findTargetById(targetId.trim(), rbac.auth.workspaceId);
      if (!target) {
        return NextResponse.json({ error: "Target not found" }, { status: 404 });
      }
      targetDomain = target.url;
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
  } catch (error: unknown) {
    logger.error("Subdomain discovery failed", { error });
    return NextResponse.json(
      { error: "Subdomain discovery failed" },
      { status: 500 }
    );
  }
}
