import { NextResponse } from "next/server";
import { createTargetSchema } from "@/schemas";
import { inspectTargetTlsAndHealth } from "@/lib/scanner/tlsInspector";
import { validateSsrfTarget } from "@/lib/security/ssrfValidator";
import { enforceRbac } from "@/lib/auth/rbac";
import {
  parseJsonBody,
  isPrismaNotFoundError,
  isPrismaUniqueConstraintError,
  clampPaginationLimit,
  apiError,
} from "@/lib/api/apiResponse";
import { logger } from "@/lib/logger";
import { recordAuditEvent } from "@/lib/audit/auditLogger";
import { broadcastSystemEvent } from "@/lib/events/systemEventBus";
import {
  createTargetRecord,
  deleteTargetById,
  findTargetById,
  findTargetByUrl,
  listTargetsWithSummary,
  updateTargetHealthAndScore,
} from "@/lib/repositories/targetRepository";

export async function GET(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR", "AUDITOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const url = new URL(req.url);
    const page = Math.max(1, Number.parseInt(url.searchParams.get("page") || "1", 10) || 1);
    const limit = clampPaginationLimit(url.searchParams.get("limit"), 100, 250);

    const { total, items } = await listTargetsWithSummary(page, limit, rbac.auth.workspaceId);

    if (url.searchParams.get("format") === "paginated") {
      return NextResponse.json({
        items,
        total,
        page,
        limit,
        totalPages: Math.ceil(total / limit),
      });
    }

    return NextResponse.json(items, {
      headers: {
        "X-Total-Count": String(total),
        "X-Page": String(page),
        "X-Limit": String(limit),
      },
    });
  } catch {
    return NextResponse.json(
      { error: "Failed to fetch targets" },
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

    const parsedBody = await parseJsonBody(req);
    if (!parsedBody.ok) return parsedBody.response;
    const parsed = createTargetSchema.safeParse(parsedBody.data);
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

    const ssrfCheck = await validateSsrfTarget(formattedUrl);
    const isDnsUnresolvable = !ssrfCheck.valid && Boolean(ssrfCheck.error?.startsWith("DNS resolution failed"));
    if (!ssrfCheck.valid && !isDnsUnresolvable) {
      return NextResponse.json(
        { error: `SSRF Security Violation: ${ssrfCheck.error}` },
        { status: 403 }
      );
    }

    const existing = await findTargetByUrl(formattedUrl, rbac.auth.workspaceId);
    if (existing) {
      return NextResponse.json(
        { error: `Target with URL '${formattedUrl}' is already registered.` },
        { status: 409 }
      );
    }

    const probe = isDnsUnresolvable
      ? { securityScore: 50, sslStatus: "Unreachable" as const }
      : await inspectTargetTlsAndHealth(formattedUrl);
    const target = await createTargetRecord({
      workspaceId: rbac.auth.workspaceId,
      name,
      url: formattedUrl,
      environment: environment || "production",
      securityScore: probe.securityScore,
      sslStatus: probe.sslStatus,
    });

    await recordAuditEvent({
      workspaceId: rbac.auth.workspaceId,
      actor: rbac.auth.userEmail || "Operator",
      action: "TARGET_CREATED",
      targetId: target.id,
      targetName: target.name,
      severity: "INFO",
      details: { url: target.url, environment: target.environment, score: target.securityScore },
    });

    broadcastSystemEvent(
      "TARGET_UPDATED",
      {
        action: "CREATED",
        targetId: target.id,
        name: target.name,
        score: target.securityScore,
      },
      rbac.auth.workspaceId
    );

    return NextResponse.json({ ...target, probeDetails: probe }, { status: 201 });
  } catch (err) {
    if (isPrismaUniqueConstraintError(err)) {
      return NextResponse.json(
        { error: "Target with this URL is already registered in your workspace." },
        { status: 409 }
      );
    }
    logger.error("Failed to create target", { error: err });
    return NextResponse.json(
      { error: "Failed to create target" },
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

    const parsedBody = await parseJsonBody<Record<string, unknown>>(req);
    if (!parsedBody.ok) return parsedBody.response;
    const { id } = parsedBody.data;
    if (typeof id !== "string" || !id.trim()) {
      return NextResponse.json({ error: "Target id is required for health probe" }, { status: 400 });
    }

    const existing = await findTargetById(id, rbac.auth.workspaceId);
    if (!existing) {
      return NextResponse.json({ error: "Target not found" }, { status: 404 });
    }

    const probe = await inspectTargetTlsAndHealth(existing.url);
    const updated = await updateTargetHealthAndScore(
      id,
      probe.sslStatus,
      undefined,
      rbac.auth.workspaceId
    );

    return NextResponse.json({ ...updated, probeDetails: probe });
  } catch {
    return NextResponse.json(
      { error: "Failed to update target health" },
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
        if (typeof body?.id === "string") {
          targetId = body.id;
        }
      } catch {
        // Body might be empty if query param used
      }
    }

    if (typeof targetId !== "string" || !targetId.trim()) {
      return NextResponse.json({ error: "Target id is required for deletion" }, { status: 400 });
    }

    await deleteTargetById(targetId, rbac.auth.workspaceId);

    await recordAuditEvent({
      workspaceId: rbac.auth.workspaceId,
      actor: rbac.auth.userEmail || "Admin",
      action: "TARGET_DELETED",
      targetId,
      severity: "WARNING",
      details: { targetId, deletedAt: new Date().toISOString() },
    });

    return NextResponse.json({ success: true, message: "Target deleted successfully" });
  } catch (error: unknown) {
    if (isPrismaNotFoundError(error)) {
      return apiError("Target not found", 404);
    }
    return apiError("Failed to delete target", 500);
  }
}
