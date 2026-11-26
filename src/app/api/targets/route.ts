import { NextResponse } from "next/server";
import { createTargetSchema } from "@/schemas";
import { inspectTargetTlsAndHealth } from "@/lib/scanner/tlsInspector";
import { enforceRbac } from "@/lib/auth/rbac";
import { recordAuditEvent } from "@/lib/audit/auditLogger";
import { broadcastSystemEvent } from "@/lib/events/systemEventBus";
import {
  createTargetRecord,
  deleteTargetById,
  findTargetById,
  findTargetByUrl,
  listTargetsWithSummary,
  recalculateTargetSecurityScore,
  updateTargetHealthAndScore,
} from "@/lib/repositories/targetRepository";

export async function GET(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR", "AUDITOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const targets = await listTargetsWithSummary();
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
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const rawBody = await req.json();
    const parsed = createTargetSchema.safeParse(rawBody);
    if (!parsed.success) {
      return NextResponse.json(
        { error: parsed.error.issues[0]?.message || "Name and URL are required" },
        { status: 400 }
      );
    }
    const { name, url, environment } = parsed.data;

    let formattedUrl = url.trim();
    if (!formattedUrl.startsWith("http://") && !formattedUrl.startsWith("https://")) {
      formattedUrl = `https://${formattedUrl}`;
    }

    const existing = await findTargetByUrl(formattedUrl);
    if (existing) {
      return NextResponse.json(
        { error: `Target with URL '${formattedUrl}' is already registered.` },
        { status: 409 }
      );
    }

    const probe = await inspectTargetTlsAndHealth(formattedUrl);
    const target = await createTargetRecord({
      name,
      url: formattedUrl,
      environment: environment || "production",
      securityScore: probe.securityScore,
      sslStatus: probe.sslStatus,
    });

    await recordAuditEvent({
      actor: rbac.auth.userEmail || "Operator",
      action: "TARGET_CREATED",
      targetId: target.id,
      targetName: target.name,
      severity: "INFO",
      details: { url: target.url, environment: target.environment, score: target.securityScore },
    });

    broadcastSystemEvent("TARGET_UPDATED", {
      action: "CREATED",
      targetId: target.id,
      name: target.name,
      score: target.securityScore,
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
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const { id } = await req.json();
    if (!id) {
      return NextResponse.json({ error: "Target id is required for health probe" }, { status: 400 });
    }

    const existing = await findTargetById(id);
    if (!existing) {
      return NextResponse.json({ error: "Target not found" }, { status: 404 });
    }

    const probe = await inspectTargetTlsAndHealth(existing.url);
    const recalculatedScore = await recalculateTargetSecurityScore(id, probe.sslStatus);
    const updated = await updateTargetHealthAndScore(id, probe.sslStatus, recalculatedScore);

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
    const rbac = await enforceRbac(req, ["ADMIN"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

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

    await deleteTargetById(targetId);

    await recordAuditEvent({
      actor: rbac.auth.userEmail || "Admin",
      action: "TARGET_DELETED",
      targetId,
      severity: "WARNING",
      details: { targetId, deletedAt: new Date().toISOString() },
    });

    return NextResponse.json({ success: true, message: "Target deleted successfully" });
  } catch (error: unknown) {
    return NextResponse.json(
      { error: "Failed to delete target", details: (error as Error).message },
      { status: 500 }
    );
  }
}
