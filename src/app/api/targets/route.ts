import { NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";

export async function GET() {
  try {
    const targets = await prisma.target.findMany({
      orderBy: { createdAt: "desc" },
      include: {
        _count: {
          select: { vulnerabilities: true, scanJobs: true },
        },
      },
    });

    return NextResponse.json(targets);
  } catch (error: unknown) {
    return NextResponse.json(
      { error: "Failed to fetch targets", details: (error as Error).message },
      { status: 500 }
    );
  }
}

export async function POST(req: Request) {
  try {
    const body = await req.json();
    const { name, url, environment } = body;

    if (!name || !url) {
      return NextResponse.json({ error: "Name and URL are required" }, { status: 400 });
    }

    // Format URL
    let formattedUrl = url.trim();
    if (!formattedUrl.startsWith("http://") && !formattedUrl.startsWith("https://")) {
      formattedUrl = `https://${formattedUrl}`;
    }

    const target = await prisma.target.create({
      data: {
        name,
        url: formattedUrl,
        environment: environment || "production",
        securityScore: 100,
        sslStatus: formattedUrl.startsWith("https://") ? "Valid" : "None",
      },
    });

    return NextResponse.json(target, { status: 201 });
  } catch (error: unknown) {
    return NextResponse.json(
      { error: "Failed to create target", details: (error as Error).message },
      { status: 500 }
    );
  }
}

export async function DELETE(req: Request) {
  try {
    const { searchParams } = new URL(req.url);
    let targetId = searchParams.get("id");

    if (!targetId) {
      try {
        const body = await req.json();
        targetId = body.id;
      } catch {
        // Body might be empty if query param used
      }
    }

    if (!targetId) {
      return NextResponse.json({ error: "Target id is required for deletion" }, { status: 400 });
    }

    // Delete target (cascades to scanJobs and vulnerabilities)
    await prisma.target.delete({
      where: { id: targetId },
    });

    return NextResponse.json({ success: true, message: "Target deleted successfully" });
  } catch (error: unknown) {
    return NextResponse.json(
      { error: "Failed to delete target", details: (error as Error).message },
      { status: 500 }
    );
  }
}
