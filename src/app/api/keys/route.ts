import { NextResponse } from "next/server";
import { z } from "zod";
import { enforceRbac } from "@/lib/auth/rbac";
import { recordAuditEvent } from "@/lib/audit/auditLogger";
import { parseJsonBody, isPrismaNotFoundError, apiError } from "@/lib/api/apiResponse";
import {
  listApiKeys,
  createApiKeyRecord,
  deleteApiKeyById,
} from "@/lib/repositories/settingsRepository";
import crypto from "node:crypto";

const createApiKeySchema = z.object({
  name: z.string().trim().min(1).max(100).optional(),
  role: z.enum(["ADMIN", "OPERATOR", "AUDITOR"]).optional().default("OPERATOR"),
  expiresInDays: z.number().int().min(1).max(3650).nullable().optional(),
});

export async function GET(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const keys = await listApiKeys(rbac.auth.workspaceId);

    const mapped = keys.map((k) => ({
      id: k.id,
      name: k.name,
      prefix: k.prefix,
      role: k.role || "OPERATOR",
      expiresAt: k.expiresAt ? k.expiresAt.toISOString() : null,
      isExpired: Boolean(k.expiresAt && k.expiresAt.getTime() <= Date.now()),
      createdAt: k.createdAt.toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric" }),
      lastUsed: k.lastUsedAt
        ? `${Math.round((Date.now() - k.lastUsedAt.getTime()) / 60000)}m ago`
        : "Never",
    }));

    return NextResponse.json(mapped);
  } catch {
    return NextResponse.json(
      { error: "Failed to fetch API keys" },
      { status: 500 }
    );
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
    const parsed = createApiKeySchema.safeParse(parsedBody.data);
    if (!parsed.success) {
      return apiError(
        parsed.error.issues[0]?.message || "Invalid API key configuration",
        400
      );
    }

    const name = parsed.data.name || "Headless CI/CD Runner Token";
    const role = parsed.data.role;
    const expiresAt = parsed.data.expiresInDays
      ? new Date(Date.now() + parsed.data.expiresInDays * 24 * 60 * 60 * 1000)
      : null;

    // Generate random secure token
    const randomBytes = crypto.randomBytes(16).toString("hex");
    const prefix = `vyd_${randomBytes.slice(0, 8)}...`;
    const fullToken = `vyd_${randomBytes}`;
    const keyHash = crypto.createHash("sha256").update(fullToken).digest("hex");

    const created = await createApiKeyRecord({
      workspaceId: rbac.auth.workspaceId,
      name,
      prefix,
      keyHash,
      role,
      expiresAt,
    });

    await recordAuditEvent({
      workspaceId: rbac.auth.workspaceId,
      actor: rbac.auth.userEmail || "Admin",
      action: "API_KEY_CREATED",
      severity: "WARNING",
      details: {
        keyId: created.id,
        name: created.name,
        prefix: created.prefix,
        role: created.role,
        expiresAt: created.expiresAt?.toISOString() || "never",
      },
    });

    return NextResponse.json(
      {
        id: created.id,
        name: created.name,
        prefix: created.prefix,
        role: created.role,
        expiresAt: created.expiresAt ? created.expiresAt.toISOString() : null,
        token: fullToken,
        createdAt: "Just now",
        lastUsed: "Never",
      },
      { status: 201 }
    );
  } catch {
    return apiError("Failed to generate API key", 500);
  }
}

export async function DELETE(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const { searchParams } = new URL(req.url);
    const id = searchParams.get("id");

    if (!id) {
      return NextResponse.json({ error: "Key id required" }, { status: 400 });
    }

    await deleteApiKeyById(id, rbac.auth.workspaceId);

    await recordAuditEvent({
      workspaceId: rbac.auth.workspaceId,
      actor: rbac.auth.userEmail || "Admin",
      action: "API_KEY_REVOKED",
      severity: "WARNING",
      details: { keyId: id },
    });

    return NextResponse.json({ success: true, message: "API token revoked" });
  } catch (error: unknown) {
    if (isPrismaNotFoundError(error)) {
      return apiError("API key not found", 404);
    }
    return apiError("Failed to revoke key", 500);
  }
}
