import { NextResponse } from "next/server";
import { z } from "zod";
import { enforceRbac } from "@/lib/auth/rbac";
import { allowsGovernanceMutation, keyRoleLabel } from "@/lib/auth/governancePolicy";
import { parseJsonBody, apiError } from "@/lib/api/apiResponse";
import {
  listApiKeys,
  createApiKeyRecord,
  deleteApiKeyById,
} from "@/lib/repositories/settingsRepository";
import crypto from "node:crypto";

const reply = (data: unknown, init: { status?: number } = {}) => NextResponse.json(data, { ...init, headers: { "Cache-Control": "private, no-store" } });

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
      role: keyRoleLabel(k.role),
      expiresAt: k.expiresAt ? k.expiresAt.toISOString() : null,
      isExpired: Boolean(k.expiresAt && k.expiresAt.getTime() <= Date.now()),
      createdAt: k.createdAt.toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric" }),
      lastUsed: k.lastUsedAt
        ? `${Math.round((Date.now() - k.lastUsedAt.getTime()) / 60000)}m ago`
        : "Never",
    }));

    return reply(mapped);
  } catch {
    return reply(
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

    if (!allowsGovernanceMutation(req, rbac.auth.source)) return reply({ error: "Administrator session required for key changes" }, { status: 403 });
    const parsedBody = await parseJsonBody<Record<string, unknown>>(req, undefined, 4096);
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
    const randomBytes = crypto.randomBytes(32).toString("hex");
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
    }, rbac.auth.userEmail || "Admin");

    return reply(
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

    if (!allowsGovernanceMutation(req, rbac.auth.source)) return reply({ error: "Administrator session required for key changes" }, { status: 403 });
    const { searchParams } = new URL(req.url);
    const id = searchParams.get("id");

    if (!id) {
      return reply({ error: "Key id required" }, { status: 400 });
    }

    if (!await deleteApiKeyById(id, rbac.auth.workspaceId, rbac.auth.userEmail || "Admin")) {
      return reply({ error: "API key not found" }, { status: 404 });
    }

    return reply({ success: true, message: "API token revoked" });
  } catch {
    return apiError("Failed to revoke key", 500);
  }
}
