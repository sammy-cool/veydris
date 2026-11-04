import { NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";

export async function GET() {
  try {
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
    const body = await req.json();
    const { url, enabled = true, notifyOnCritical = true, notifyOnHigh = true } = body;

    let config = await prisma.webhookConfig.findFirst();
    if (config) {
      config = await prisma.webhookConfig.update({
        where: { id: config.id },
        data: {
          url: url || config.url,
          enabled,
          notifyOnCritical,
          notifyOnHigh,
        },
      });
    } else {
      config = await prisma.webhookConfig.create({
        data: {
          url: url || "",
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
