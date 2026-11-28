import { NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { enforceRbac } from "@/lib/auth/rbac";
import { validateSsrfTarget } from "@/lib/security/ssrfValidator";
import { parseJsonBody } from "@/lib/api/apiResponse";

export async function GET(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    let config = await prisma.webhookConfig.findFirst();
    if (!config) {
      config = await prisma.webhookConfig.create({
        data: {
          url: "",
          enabled: false,
          notifyOnCritical: true,
          notifyOnHigh: true,
        },
      });
    }

    return NextResponse.json(config);
  } catch {
    return NextResponse.json({ error: "Failed to load webhook configuration" }, { status: 500 });
  }
}

export async function POST(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const parsedBody = await parseJsonBody<Record<string, unknown>>(req);
    if (!parsedBody.ok) return parsedBody.response;
    const { url, enabled = true, notifyOnCritical = true, notifyOnHigh = true } = parsedBody.data;
    const trimmedUrl = typeof url === "string" ? url.trim() : undefined;

    if (trimmedUrl && trimmedUrl.length > 0) {
      const ssrfCheck = await validateSsrfTarget(trimmedUrl);
      if (!ssrfCheck.valid) {
        return NextResponse.json(
          { error: `Invalid Webhook URL: ${ssrfCheck.error}` },
          { status: 400 }
        );
      }
    }

    const result = await prisma.$transaction(async (tx) => {
      const current = await tx.webhookConfig.findFirst();
      const effectiveUrl = trimmedUrl !== undefined ? trimmedUrl : (current?.url ?? "");
      const nextEnabled = Boolean(enabled);

      if (nextEnabled && !effectiveUrl) {
        return {
          errorResponse: NextResponse.json(
            { error: "Webhook URL is required when webhook notifications are enabled." },
            { status: 400 }
          ),
        };
      }

      if (current) {
        const updated = await tx.webhookConfig.update({
          where: { id: current.id },
          data: {
            url: trimmedUrl !== undefined ? trimmedUrl : current.url,
            enabled: nextEnabled,
            notifyOnCritical: Boolean(notifyOnCritical),
            notifyOnHigh: Boolean(notifyOnHigh),
          },
        });
        return { config: updated };
      }
      const created = await tx.webhookConfig.create({
        data: {
          url: trimmedUrl ?? "",
          enabled: nextEnabled,
          notifyOnCritical: Boolean(notifyOnCritical),
          notifyOnHigh: Boolean(notifyOnHigh),
        },
      });
      return { config: created };
    });

    if ("errorResponse" in result && result.errorResponse) {
      return result.errorResponse;
    }

    return NextResponse.json(result.config);
  } catch {
    return NextResponse.json({ error: "Failed to update webhook configuration" }, { status: 500 });
  }
}
