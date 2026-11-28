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
  } catch (error: any) {
    return NextResponse.json({ error: error.message }, { status: 500 });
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

    let config = await prisma.webhookConfig.findFirst();
    const effectiveUrl = trimmedUrl !== undefined ? trimmedUrl : (config?.url ?? "");
    const nextEnabled = Boolean(enabled);

    if (nextEnabled && !effectiveUrl) {
      return NextResponse.json(
        { error: "Webhook URL is required when webhook notifications are enabled." },
        { status: 400 }
      );
    }

    if (config) {
      config = await prisma.webhookConfig.update({
        where: { id: config.id },
        data: {
          url: trimmedUrl !== undefined ? trimmedUrl : config.url,
          enabled: nextEnabled,
          notifyOnCritical: Boolean(notifyOnCritical),
          notifyOnHigh: Boolean(notifyOnHigh),
        },
      });
    } else {
      config = await prisma.webhookConfig.create({
        data: {
          url: trimmedUrl ?? "",
          enabled: nextEnabled,
          notifyOnCritical: Boolean(notifyOnCritical),
          notifyOnHigh: Boolean(notifyOnHigh),
        },
      });
    }

    return NextResponse.json(config);
  } catch (error: any) {
    return NextResponse.json({ error: error.message }, { status: 500 });
  }
}
