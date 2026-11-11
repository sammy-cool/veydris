import { NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { enforceRbac } from "@/lib/auth/rbac";
import { validateSsrfTarget } from "@/lib/security/ssrfValidator";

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
          url: "https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX",
          enabled: true,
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

    const body = await req.json();
    const { url, enabled = true, notifyOnCritical = true, notifyOnHigh = true } = body;

    if (url && typeof url === "string" && url.trim().length > 0) {
      const ssrfCheck = await validateSsrfTarget(url.trim());
      if (!ssrfCheck.valid) {
        return NextResponse.json(
          { error: `Invalid Webhook URL: ${ssrfCheck.error}` },
          { status: 400 }
        );
      }
    }

    let config = await prisma.webhookConfig.findFirst();
    if (config) {
      config = await prisma.webhookConfig.update({
        where: { id: config.id },
        data: {
          url: url !== undefined ? url.trim() : config.url,
          enabled,
          notifyOnCritical,
          notifyOnHigh,
        },
      });
    } else {
      config = await prisma.webhookConfig.create({
        data: {
          url: url ? url.trim() : "",
          enabled,
          notifyOnCritical,
          notifyOnHigh,
        },
      });
    }

    return NextResponse.json(config);
  } catch (error: any) {
    return NextResponse.json({ error: error.message }, { status: 500 });
  }
}
