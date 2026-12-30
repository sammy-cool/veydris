import { NextResponse } from "next/server";
import { z } from "zod";
import { enforceRbac } from "@/lib/auth/rbac";
import { isPrismaNotFoundError, parseJsonBody } from "@/lib/api/apiResponse";
import { allowsGovernanceMutation, explicitDisabled, keyRoleLabel, type MemberChange } from "@/lib/auth/governancePolicy";
import {
  createPasswordResetTokenRecord,
  findUserById,
  listWorkspaceUsers,
  provisionInvitedUserAtomic,
  updateWorkspaceName,
  mutateWorkspaceMember,
} from "@/lib/repositories/userRepository";

const reply = (data: unknown, init: { status?: number } = {}) => NextResponse.json(data, { ...init, headers: { "Cache-Control": "private, no-store" } });
const teamEmailSchema = z.string().trim().toLowerCase().email();

type RbacRole = "ADMIN" | "OPERATOR" | "AUDITOR";

const ROLE_LABELS: Record<RbacRole, string> = {
  ADMIN: "ADMIN (Full Control)",
  OPERATOR: "OPERATOR (Scans & Triage)",
  AUDITOR: "AUDITOR (Read-Only & Compliance)",
};

const ROLE_BADGES: Record<RbacRole, string> = {
  ADMIN: "bg-brand-500/10 text-brand-400 border-brand-500/20",
  OPERATOR: "bg-emerald-500/10 text-emerald-400 border-emerald-500/20",
  AUDITOR: "bg-cyan-500/10 text-cyan-400 border-cyan-500/20",
};

function normalizeInviteRole(raw: unknown): RbacRole | null {
  const val = typeof raw === "string" ? raw.trim().toUpperCase() : "";
  if (val === "ADMIN" || val === "WORKSPACE ADMINISTRATOR") return "ADMIN";
  if (val === "OPERATOR" || val === "SECURITY OPERATOR" || val === "DEVOPS ENGINEER") return "OPERATOR";
  if (val === "AUDITOR" || val === "READ-ONLY" || val === "READONLY") return "AUDITOR";
  return null;
}

function serializeWorkspaceUser(
  u: {
    id: string;
    name: string;
    email: string;
    role: string;
    disabled: boolean;
    totpEnabled: boolean;
    createdAt: Date;
  },
  currentEmail?: string
) {
  const canonicalRole = keyRoleLabel(u.role) as RbacRole | "INVALID";
  return {
    id: u.id,
    name: u.name,
    email: u.email,
    role: canonicalRole,
    roleLabel: canonicalRole === "INVALID" ? "Invalid role" : ROLE_LABELS[canonicalRole],
    roleBadge: canonicalRole === "INVALID" ? ROLE_BADGES.AUDITOR : ROLE_BADGES[canonicalRole],
    status: u.disabled ? "Suspended" : "Active",
    disabled: u.disabled,
    totpEnabled: u.totpEnabled,
    createdAt: u.createdAt.toISOString(),
    isCurrentUser: Boolean(currentEmail && currentEmail.toLowerCase() === u.email.toLowerCase()),
  };
}

async function listSerializedWorkspaceUsers(currentEmail?: string, workspaceId?: string) {
  const users = await listWorkspaceUsers(workspaceId);
  return users.map((u) => serializeWorkspaceUser(u, currentEmail));
}

export async function GET(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN", "OPERATOR", "AUDITOR"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    const members = await listSerializedWorkspaceUsers(rbac.auth.userEmail, rbac.auth.workspaceId);
    return reply(members);
  } catch {
    return reply({ error: "Failed to load workspace users" }, { status: 500 });
  }
}

export async function POST(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    if (!allowsGovernanceMutation(req, rbac.auth.source)) return reply({ error: "Administrator session required for governance changes" }, { status: 403 });
    const parsedBody = await parseJsonBody<Record<string, unknown>>(req, undefined, 4096);
    if (!parsedBody.ok) return parsedBody.response;
    const { name, email, role } = parsedBody.data;

    if (typeof name !== "string" || !name.trim() || name.trim().length > 100 || typeof email !== "string" || !email.trim()) {
      return reply({ error: "Name and email strings are required" }, { status: 400 });
    }

    const parsedEmail = teamEmailSchema.safeParse(email);
    if (!parsedEmail.success) {
      return reply({ error: "A valid email address is required" }, { status: 400 });
    }

    const canonicalRole = role === undefined ? "AUDITOR" : normalizeInviteRole(role);
    if (!canonicalRole) {
      return reply(
        { error: "Invalid role. Must be ADMIN, OPERATOR, or AUDITOR." },
        { status: 400 }
      );
    }
    const provisioned = await provisionInvitedUserAtomic({
      workspaceId: rbac.auth.workspaceId,
      email: parsedEmail.data,
      name: name.trim(),
      role: canonicalRole,
      ttlHours: 24,
      auditActor: rbac.auth.userEmail || "Admin",
    });

    if (provisioned.conflict) {
      return reply(
        { error: "A user with this email address already exists" },
        { status: 409 }
      );
    }

    const members = await listSerializedWorkspaceUsers(rbac.auth.userEmail, rbac.auth.workspaceId);
    return reply(
      {
        success: true,
        member: serializeWorkspaceUser(provisioned.user, rbac.auth.userEmail),
        inviteUrl: `/reset-password?token=${encodeURIComponent(provisioned.rawToken)}`,
        expiresAt: provisioned.expiresAt.toISOString(),
        members,
      },
      { status: 201 }
    );
  } catch {
    return reply({ error: "Failed to provision team user" }, { status: 500 });
  }
}

function parseMemberChange(action: unknown, role: unknown, disabled: unknown): MemberChange | null {
  if (action === "update_role") {
    const next = normalizeInviteRole(role);
    return next ? { kind: "role", role: next } : null;
  }
  if (action === "toggle_disabled") return { kind: "disabled", disabled: explicitDisabled(disabled) };
  if (action === "revoke_sessions") return { kind: "revoke" };
  return null;
}

function mutationError(result: Awaited<ReturnType<typeof mutateWorkspaceMember>>) {
  if (result === "MISSING") return reply({ error: "User not found" }, { status: 404 });
  if (result === "DENIED") return reply({ error: "Cannot remove your own access or the last active ADMIN account." }, { status: 403 });
  if (result === "STALE") return reply({ error: "Member changed. Refresh before retrying." }, { status: 409 });
  return null;
}

async function issueMemberResetLink(workspaceId: string, userId: string, actor: string) {
  const member = await findUserById(userId);
  if (!member || member.workspaceId !== workspaceId || member.disabled) {
    return reply({ error: "Active user not found" }, { status: 404 });
  }
  const { rawToken, expiresAt } = await createPasswordResetTokenRecord(member.id, "RESET", 15, { workspaceId, actor });
  return reply({ success: true, resetUrl: `/reset-password?token=${encodeURIComponent(rawToken)}`, expiresAt: expiresAt.toISOString(), email: member.email });
}

export async function PATCH(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    if (!allowsGovernanceMutation(req, rbac.auth.source)) return reply({ error: "Administrator session required for governance changes" }, { status: 403 });
    const parsedBody = await parseJsonBody<Record<string, unknown>>(req, undefined, 4096);
    if (!parsedBody.ok) return parsedBody.response;
    const { userId, action, role, disabled, workspaceName } = parsedBody.data;
    const actor = rbac.auth.userEmail || rbac.auth.keyName || "Admin";

    if (action === "update_workspace") {
      if (typeof workspaceName !== "string" || !workspaceName.trim() || workspaceName.trim().length > 80) {
        return reply(
          { error: "Workspace name must be between 1 and 80 characters." },
          { status: 400 }
        );
      }
      const updatedWorkspace = await updateWorkspaceName(rbac.auth.workspaceId, workspaceName.trim(), actor);
      return reply({ success: true, workspace: updatedWorkspace });
    }

    if (typeof userId !== "string" || !userId.trim()) {
      return reply({ error: "userId is required" }, { status: 400 });
    }

    if (action === "create_reset_link") {
      return await issueMemberResetLink(rbac.auth.workspaceId, userId.trim(), actor);
    }
    let change: MemberChange | null;
    try { change = parseMemberChange(action, role, disabled); }
    catch { return reply({ error: "Invalid member change" }, { status: 400 }); }
    if (!change) return reply({ error: "Unsupported or invalid user action" }, { status: 400 });
    const result = await mutateWorkspaceMember({ workspaceId: rbac.auth.workspaceId, userId: userId.trim(), actor, actorId: rbac.auth.userId, change });
    const error = mutationError(result);
    if (error) return error;

    const members = await listSerializedWorkspaceUsers(rbac.auth.userEmail, rbac.auth.workspaceId);
    return reply({ success: true, members });
  } catch (error) {
    if (error && typeof error === "object" && "code" in error && error.code === "P2034") return reply({ error: "Concurrent update. Refresh before retrying." }, { status: 409 });
    return reply({ error: "Failed to update workspace user" }, { status: 500 });
  }
}

export async function DELETE(req: Request) {
  try {
    const rbac = await enforceRbac(req, ["ADMIN"]);
    if (!rbac.allowed) {
      return rbac.errorResponse!;
    }

    if (!allowsGovernanceMutation(req, rbac.auth.source)) return reply({ error: "Administrator session required for governance changes" }, { status: 403 });
    const { searchParams } = new URL(req.url);
    const id = searchParams.get("id")?.trim();

    if (!id) {
      return reply({ error: "Member id is required" }, { status: 400 });
    }

    const result = await mutateWorkspaceMember({ workspaceId: rbac.auth.workspaceId, userId: id, actor: rbac.auth.userEmail || "Admin", actorId: rbac.auth.userId, change: { kind: "delete" } });
    const error = mutationError(result);
    if (error) return error;

    const members = await listSerializedWorkspaceUsers(rbac.auth.userEmail, rbac.auth.workspaceId);
    return reply({ success: true, members });
  } catch (err) {
    if (isPrismaNotFoundError(err)) {
      return reply({ error: "User not found" }, { status: 404 });
    }
    return reply({ error: "Failed to remove workspace user" }, { status: 500 });
  }
}
