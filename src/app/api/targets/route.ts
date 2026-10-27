import { NextResponse } from "next/server";
import { prisma } from "@/lib/db/prisma";
import { inspectTargetTlsAndHealth } from "@/lib/scanner/tlsInspector";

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

    const existing = await prisma.target.findUnique({ where: { url: formattedUrl } });
    if (existing) {
      return NextResponse.json(
        { error: `Target with URL '${formattedUrl}' is already registered.` },
        { status: 409 }
      );
    }

    // Automatically probe target SSL status & live perimeter reachability
    const probe = await inspectTargetTlsAndHealth(formattedUrl);

    const target = await prisma.target.create({
      data: {
        name,
        url: formattedUrl,
        environment: environment || "production",
        securityScore: probe.securityScore,
        sslStatus: probe.sslStatus,
      },
    });

    return NextResponse.json({ ...target, probeDetails: probe }, { status: 201 });
  } catch (error: unknown) {
    return NextResponse.json(
      { error: "Failed to create target", details: (error as Error).message },
      { status: 500 }
    );
  }
}

export async function PATCH(req: Request) {
  try {
    const body = await req.json();
    const { id } = body;

    if (!id) {
      return NextResponse.json({ error: "Target id is required for health probe" }, { status: 400 });
    }

    const existing = await prisma.target.findUnique({ where: { id } });
    if (!existing) {
      return NextResponse.json({ error: "Target not found" }, { status: 404 });
    }

    // Run dynamic live SSL & perimeter probe
    const probe = await inspectTargetTlsAndHealth(existing.url);

    const updated = await prisma.target.update({
      where: { id },
      data: {
        sslStatus: probe.sslStatus,
        securityScore: probe.securityScore,
      },
      include: {
        _count: {
          select: { vulnerabilities: true, scanJobs: true },
        },
      },
    });

    return NextResponse.json({ ...updated, probeDetails: probe });
  } catch (error: unknown) {
    return NextResponse.json(
      { error: "Failed to update target health", details: (error as Error).message },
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
