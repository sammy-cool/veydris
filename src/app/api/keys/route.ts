import { NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { validateRequestAuth } from "@/lib/auth/apiKeyValidator";
import crypto from "node:crypto";

export async function GET() {
  try {
    const keys = await prisma.apiKey.findMany({
      orderBy: { createdAt: "desc" },
    });

    const mapped = keys.map((k) => ({
      id: k.id,
      name: k.name,
      prefix: k.prefix,
      createdAt: k.createdAt.toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric" }),
      lastUsed: k.lastUsedAt
        ? `${Math.round((Date.now() - k.lastUsedAt.getTime()) / 60000)}m ago`
        : "Never",
    }));

    return NextResponse.json(mapped);
  } catch (error: any) {
    return NextResponse.json(
      { error: "Failed to fetch API keys", details: error.message },
      { status: 500 }
    );
  }
}

export async function POST(req: Request) {
  try {
    const auth = await validateRequestAuth(req);
    if (!auth.authenticated) {
      return NextResponse.json(
        { error: "Unauthorized: Generating API keys requires internal session or valid authorization token." },
        { status: 401 }
      );
    }

    const body = await req.json().catch(() => ({}));
    const name = body.name || "Headless CI/CD Runner Token";

    // Generate random secure token
    const randomBytes = crypto.randomBytes(16).toString("hex");
    const prefix = `vyd_live_${randomBytes.slice(0, 6)}...`;
    const fullToken = `vyd_${randomBytes}`;
    const keyHash = crypto.createHash("sha256").update(fullToken).digest("hex");

    const created = await prisma.apiKey.create({
      data: {
        name,
        prefix,
        keyHash,
      },
    });

    return NextResponse.json({
      id: created.id,
      name: created.name,
      prefix: created.prefix,
      token: fullToken,
      createdAt: "Just now",
      lastUsed: "Never",
    });
  } catch (error: any) {
    return NextResponse.json(
      { error: "Failed to generate API key", details: error.message },
      { status: 500 }
    );
  }
}

export async function DELETE(req: Request) {
  try {
    const auth = await validateRequestAuth(req);
    if (!auth.authenticated) {
      return NextResponse.json(
        { error: "Unauthorized: Revoking API keys requires internal session or valid authorization token." },
        { status: 401 }
      );
    }

    const { searchParams } = new URL(req.url);
    const id = searchParams.get("id");

    if (!id) {
      return NextResponse.json({ error: "Key id required" }, { status: 400 });
    }

    await prisma.apiKey.delete({
      where: { id },
    });

    return NextResponse.json({ success: true, message: "API token revoked" });
  } catch (error: any) {
    return NextResponse.json(
      { error: "Failed to revoke key", details: error.message },
      { status: 500 }
    );
  }
}
